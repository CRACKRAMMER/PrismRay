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
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
                if meta.file_type().is_symlink() {
                    return Err("refusing to load system proxy snapshot through symlink".into());
                }
                let my_uid = unsafe { libc::geteuid() };
                if meta.uid() != my_uid || (meta.permissions().mode() & 0o077) != 0 {
                    return Err(
                        "refusing to load system proxy snapshot with unsafe ownership/permissions"
                            .into(),
                    );
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
                if meta.file_type().is_symlink() {
                    return Err("refusing to load system proxy snapshot through symlink".into());
                }
            }
        }
        let raw = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let settings: Vec<ProxySetting> =
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        #[cfg(target_os = "macos")]
        let active_mac_services: Option<std::collections::HashSet<String>> =
            run_restore_cmd(&["networksetup".into(), "-listallnetworkservices".into()])
                .ok()
                .map(|s| {
                    s.lines()
                        .skip(1)
                        .filter(|l| !l.is_empty() && !l.starts_with('*'))
                        .map(|l| l.to_string())
                        .collect()
                });
        let mut errors: Vec<String> = Vec::new();
        for s in settings.iter().rev() {
            if s.write.is_empty() && s.restore_args.is_empty() {
                errors.push("invalid proxy snapshot entry".into());
                continue;
            }
            let args = if !s.restore_args.is_empty() {
                s.restore_args.clone()
            } else {
                let mut a = s.write.clone();
                a.push(s.value.clone());
                a
            };
            if let Err(e) = validate_restore_command(&args) {
                errors.push(e);
                continue;
            }
            #[cfg(target_os = "macos")]
            if args.first().map(String::as_str) == Some("networksetup") && args.len() >= 3 {
                if let Some(ref active) = active_mac_services {
                    if !active.contains(&args[2]) {
                        continue;
                    }
                }
            }
            if let Err(e) = run_restore_cmd(&args) {
                errors.push(e);
            }
        }
        let _ = std::fs::remove_file(&self.path);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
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
                let mut set_restore = vec![
                    "networksetup".into(),
                    format!("-set{kind}"),
                    service.into(),
                    host.clone(),
                    old_port.clone(),
                ];
                if state == "off" && host.is_empty() {
                    // When proxy was previously disabled with an empty server, restoring state="off"
                    // suffices and avoids networksetup rejecting empty host arguments on newer macOS.
                    set_restore = vec![
                        "networksetup".into(),
                        format!("-set{kind}state"),
                        service.into(),
                        "off".into(),
                    ];
                }
                settings.push(ProxySetting {
                    restore_args: set_restore,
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

fn is_ps_unicode_single_quote(c: char) -> bool {
    matches!(c, '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

fn is_ps_disallowed_value_char(c: char) -> bool {
    c.is_control() || is_ps_unicode_single_quote(c)
}

/// Resolves an allowlisted bare system proxy tool name strictly from trusted OS directories
/// so a tampered `PATH` or snapshot can never execute user-controlled binaries.
fn resolve_trusted_restore_tool(name: &str) -> Result<String, String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(format!("refusing untrusted tool path: {name:?}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let p = Path::new(dir).join(name);
            if !p.is_file() {
                continue;
            }
            let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if let Ok(meta) = std::fs::metadata(&canon) {
                let mode = meta.permissions().mode();
                if meta.is_file() && meta.uid() == 0 && (mode & 0o022) == 0 && (mode & 0o111) != 0 {
                    return Ok(p.to_string_lossy().into_owned());
                }
            }
        }
        Err(format!("trusted system tool {name:?} not found"))
    }
    #[cfg(windows)]
    {
        if name.eq_ignore_ascii_case("powershell.exe") || name.eq_ignore_ascii_case("powershell") {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
            let ps = Path::new(&sys_root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if ps.is_file() {
                return Ok(ps.to_string_lossy().into_owned());
            }
        }
        Err(format!("trusted system tool {name:?} not found"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(format!("trusted system tool {name:?} not supported"))
    }
}

/// Validates persisted restore commands against a strict per-platform allowlist so a tampered
/// `system-proxy.json` can never execute arbitrary programs or scripts.
fn validate_restore_command(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("empty proxy restore command".into());
    }
    let bin = args[0].as_str();
    if bin.is_empty() || bin.contains('/') || bin.contains('\\') || bin.contains("..") {
        return Err(format!(
            "refusing to execute path-qualified command from system-proxy.json: {:?}",
            args[0]
        ));
    }
    match bin {
        "gsettings"
            if args.len() == 5
                && args[1] == "set"
                && matches!(
                    args[2].as_str(),
                    "org.gnome.system.proxy"
                        | "org.gnome.system.proxy.http"
                        | "org.gnome.system.proxy.https"
                        | "org.gnome.system.proxy.socks"
                        | "org.gnome.system.proxy.ftp"
                )
                && matches!(
                    args[3].as_str(),
                    "mode" | "host" | "port" | "ignore-hosts" | "use-same-proxy"
                )
                && !args[4].starts_with('-')
                && !args[4].chars().any(|c| c.is_control()) =>
        {
            return Ok(());
        }
        "kwriteconfig5" | "kwriteconfig6"
            if args.len() == 8
                && args[1] == "--file"
                && args[2] == "kioslaverc"
                && args[3] == "--group"
                && args[4] == "Proxy Settings"
                && args[5] == "--key"
                && matches!(
                    args[6].as_str(),
                    "httpProxy"
                        | "httpsProxy"
                        | "ftpProxy"
                        | "socksProxy"
                        | "NoProxyFor"
                        | "ProxyType"
                )
                && !args[7].starts_with('-')
                && !args[7].chars().any(|c| c.is_control()) =>
        {
            return Ok(());
        }
        "dbus-send"
            if args.len() == 6
                && args[1] == "--session"
                && args[2] == "--type=signal"
                && args[3] == "/KIO/Scheduler"
                && args[4] == "org.kde.KIO.Scheduler.reparseSlaveConfiguration"
                && args[5].starts_with("string:")
                && !args[5].chars().any(|c| c.is_control()) =>
        {
            return Ok(());
        }
        "qdbus" | "qdbus6"
            if args.len() == 5
                && matches!(
                    args[1].as_str(),
                    "org.kde.klauncher5" | "org.kde.klauncher6"
                )
                && args[2] == "/KIO/Scheduler"
                && args[3] == "org.kde.KIO.Scheduler.reparseSlaveConfiguration"
                && !args[4].starts_with('-')
                && !args[4].chars().any(|c| c.is_control()) =>
        {
            return Ok(());
        }
        "networksetup"
            if (args.len() == 4
                && matches!(
                    args[1].as_str(),
                    "-setwebproxystate" | "-setsecurewebproxystate"
                )
                && matches!(args[3].as_str(), "on" | "off")
                && !args[2].starts_with('-')
                && !args[2].chars().any(|c| c.is_control()))
                || (args.len() == 5
                    && matches!(args[1].as_str(), "-setwebproxy" | "-setsecurewebproxy")
                    && !args[2].starts_with('-')
                    && !args[3].starts_with('-')
                    && !args[4].starts_with('-')
                    && args[2..].iter().all(|a| !a.chars().any(|c| c.is_control()))) =>
        {
            return Ok(());
        }
        "powershell.exe" | "powershell"
            if args.len() == 5
                && args[1].eq_ignore_ascii_case("-NoProfile")
                && args[2].eq_ignore_ascii_case("-NonInteractive")
                && args[3].eq_ignore_ascii_case("-EncodedCommand") =>
        {
            if let Ok(raw) = general_purpose::STANDARD.decode(&args[4]) {
                let (chunks, rem) = raw.as_chunks::<2>();
                if rem.is_empty() {
                    let u16s: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
                    if let Ok(script) = String::from_utf16(&u16s) {
                        const EXPECTED_PREFIX: &str = "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';";
                        const EXPECTED_REFRESH: &str = r#";Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class PrismRayWinInet { [DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr h,int option,IntPtr buffer,int length); }';[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0)|Out-Null;[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)|Out-Null"#;
                        if let Some(rest) = script.strip_prefix(EXPECTED_PREFIX) {
                            let body = rest.strip_suffix(EXPECTED_REFRESH).unwrap_or(rest);
                            // Reject PowerShell Unicode single-quote aliases and control/newline
                            // statement separators across the entire command body.
                            if body.chars().any(is_ps_disallowed_value_char) {
                                return Err(format!(
                                    "refusing to execute untrusted command from system-proxy.json: {:?}",
                                    args[0]
                                ));
                            }
                            // Split on `;` only outside PowerShell single-quoted strings
                            // (where `''` represents an escaped literal single quote).
                            let mut stmts: Vec<&str> = Vec::new();
                            let bytes = body.as_bytes();
                            let mut in_quote = false;
                            let mut start = 0usize;
                            let mut i = 0usize;
                            while i < bytes.len() {
                                if bytes[i] == b'\'' {
                                    if in_quote && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                                        i += 2;
                                        continue;
                                    }
                                    in_quote = !in_quote;
                                } else if bytes[i] == b';' && !in_quote {
                                    if start < i {
                                        stmts.push(&body[start..i]);
                                    }
                                    start = i + 1;
                                }
                                i += 1;
                            }
                            if start < body.len() {
                                stmts.push(&body[start..]);
                            }
                            let valid_body = !in_quote
                                && !stmts.is_empty()
                                && stmts.iter().all(|stmt| {
                                    if let Some(after) = stmt
                                        .strip_prefix("Remove-ItemProperty -LiteralPath $p -Name ")
                                    {
                                        matches!(
                                            after,
                                            "ProxyEnable -ErrorAction SilentlyContinue"
                                                | "ProxyServer -ErrorAction SilentlyContinue"
                                                | "ProxyOverride -ErrorAction SilentlyContinue"
                                        )
                                    } else if let Some(after) =
                                        stmt.strip_prefix("Set-ItemProperty -LiteralPath $p -Name ")
                                    {
                                        if let Some(v) = after.strip_prefix("ProxyEnable -Value ") {
                                            !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())
                                        } else if let Some(v) = after
                                            .strip_prefix("ProxyServer -Value ")
                                            .or_else(|| after.strip_prefix("ProxyOverride -Value "))
                                        {
                                            v.len() >= 2
                                                && v.starts_with('\'')
                                                && v.ends_with('\'')
                                                && !v[1..v.len() - 1]
                                                    .replace("''", "")
                                                    .contains('\'')
                                                && !v.chars().any(is_ps_disallowed_value_char)
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                });
                            if valid_body {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Err(format!(
        "refusing to execute untrusted command from system-proxy.json: {:?}",
        args[0]
    ))
}

fn run_restore_cmd(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    let resolved = resolve_trusted_restore_tool(&args[0])?;
    let out = Command::new(&resolved)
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

fn run_cmd(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    let prog = resolve_trusted_restore_tool(&args[0])?;
    let out = Command::new(&prog)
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
    let mut cleaned = String::with_capacity(s.len() + 2);
    cleaned.push('\'');
    for c in s.chars() {
        if c.is_control() {
            continue;
        }
        if c == '\'' || is_ps_unicode_single_quote(c) {
            cleaned.push_str("''");
        } else {
            cleaned.push(c);
        }
    }
    cleaned.push('\'');
    cleaned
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

#[cfg(test)]
mod tests {
    use super::{gnome_proxy_settings, powershell_cmd, validate_restore_command};

    #[test]
    fn restore_command_allowlist_blocks_arbitrary_binaries() {
        for s in gnome_proxy_settings("127.0.0.1", 10808) {
            let mut args = s.write.clone();
            args.push("'none'".into());
            assert!(
                validate_restore_command(&args).is_ok(),
                "expected GNOME restore args {args:?} to be allowed"
            );
        }
        assert!(validate_restore_command(&[
            "kwriteconfig6".into(),
            "--file".into(),
            "kioslaverc".into(),
            "--group".into(),
            "Proxy Settings".into(),
            "--key".into(),
            "ProxyType".into(),
            "0".into(),
        ])
        .is_ok());
        assert!(validate_restore_command(&[
            "dbus-send".into(),
            "--session".into(),
            "--type=signal".into(),
            "/KIO/Scheduler".into(),
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration".into(),
            "string:".into(),
        ])
        .is_ok());
        assert!(validate_restore_command(&[
            "qdbus6".into(),
            "org.kde.klauncher6".into(),
            "/KIO/Scheduler".into(),
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration".into(),
            "".into(),
        ])
        .is_ok());
        assert!(validate_restore_command(&[
            "networksetup".into(),
            "-setwebproxystate".into(),
            "Wi-Fi".into(),
            "off".into(),
        ])
        .is_ok());
        let valid_ps = powershell_cmd(concat!(
            "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';",
            "Set-ItemProperty -LiteralPath $p -Name ProxyEnable -Value 1;",
            "Set-ItemProperty -LiteralPath $p -Name ProxyServer -Value 'http=127.0.0.1:8080;https=127.0.0.1:8080';",
            "Set-ItemProperty -LiteralPath $p -Name ProxyOverride -Value 'localhost;127.*;<local>';",
            ";Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class PrismRayWinInet { [DllImport(\"wininet.dll\")] public static extern bool InternetSetOption(IntPtr h,int option,IntPtr buffer,int length); }';[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0)|Out-Null;[PrismRayWinInet]::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)|Out-Null"
        ));
        assert!(validate_restore_command(&valid_ps).is_ok());

        let evil_ps = powershell_cmd(
            "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';calc.exe",
        );
        assert!(validate_restore_command(&evil_ps).is_err());

        let evil_ps_add_type = powershell_cmd(
            "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';Set-ItemProperty -LiteralPath $p -Name ProxyEnable -Value 0;Add-Type -TypeDefinition 'evil'",
        );
        assert!(validate_restore_command(&evil_ps_add_type).is_err());

        assert!(validate_restore_command(&["/bin/sh".into(), "-c".into(), "id".into()]).is_err());
        assert!(validate_restore_command(&[
            "gsettings".into(),
            "set".into(),
            "org.gnome.desktop.background".into(),
            "picture-uri".into(),
            "'x'".into(),
        ])
        .is_err());
        assert!(validate_restore_command(&[
            "networksetup".into(),
            "-setdnsservers".into(),
            "Wi-Fi".into(),
            "1.1.1.1".into(),
        ])
        .is_err());

        // Path-qualified allowlisted basename must be rejected.
        assert!(validate_restore_command(&[
            "/tmp/gsettings".into(),
            "set".into(),
            "org.gnome.system.proxy".into(),
            "mode".into(),
            "'none'".into(),
        ])
        .is_err());

        // Arbitrary kwriteconfig file / key must be rejected.
        assert!(validate_restore_command(&[
            "kwriteconfig6".into(),
            "--file".into(),
            "/tmp/evilrc".into(),
            "--group".into(),
            "Proxy Settings".into(),
            "--key".into(),
            "ProxyType".into(),
            "0".into(),
        ])
        .is_err());
        assert!(validate_restore_command(&[
            "kwriteconfig6".into(),
            "--file".into(),
            "kioslaverc".into(),
            "--group".into(),
            "Proxy Settings".into(),
            "--key".into(),
            "ArbitraryKey".into(),
            "1".into(),
        ])
        .is_err());

        // Leading-dash flag injection in gsettings / kwriteconfig values must be rejected.
        assert!(validate_restore_command(&[
            "gsettings".into(),
            "set".into(),
            "org.gnome.system.proxy".into(),
            "mode".into(),
            "--schemadir=/tmp/evil".into(),
        ])
        .is_err());
        assert!(validate_restore_command(&[
            "kwriteconfig6".into(),
            "--file".into(),
            "kioslaverc".into(),
            "--group".into(),
            "Proxy Settings".into(),
            "--key".into(),
            "ProxyType".into(),
            "--delete".into(),
        ])
        .is_err());

        // Unicode single-quote & newline PowerShell breakouts must be rejected.
        let evil_ps_unicode = powershell_cmd(
            "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';Set-ItemProperty -LiteralPath $p -Name ProxyServer -Value 'a\u{2019}\ncalc.exe\u{2018}'",
        );
        assert!(validate_restore_command(&evil_ps_unicode).is_err());
        let evil_ps_newline = powershell_cmd(
            "$ErrorActionPreference='Stop';$p='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';Set-ItemProperty -LiteralPath $p -Name ProxyServer -Value 'a'\ncalc.exe",
        );
        assert!(validate_restore_command(&evil_ps_newline).is_err());
    }
}
