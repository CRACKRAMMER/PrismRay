// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::fileutil;

const LINUX_DESKTOP_FILE_NAME: &str = "prismray.desktop";
const MAC_PLIST_FILE_NAME: &str = "com.crackrammer.prismray.plist";
const MAC_LAUNCH_LABEL: &str = "com.crackrammer.prismray";
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const WINDOWS_RUN_VALUE: &str = "PrismRay";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub minimized: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub executable: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Default)]
pub struct AutostartManager {
    pub config_home: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
}

impl AutostartManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn current_os() -> &'static str {
        if cfg!(target_os = "android") {
            "android"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "macos") {
            "darwin"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "other"
        }
    }

    fn config_home(&self) -> Result<PathBuf, String> {
        if let Some(ref p) = self.config_home {
            return Ok(p.clone());
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg.trim()));
            }
        }
        let home = self.home_dir()?;
        Ok(home.join(".config"))
    }

    fn home_dir(&self) -> Result<PathBuf, String> {
        if let Some(ref p) = self.home_dir {
            return Ok(p.clone());
        }
        std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(PathBuf::from)
            .map_err(|_| "cannot resolve user home directory".into())
    }

    fn linux_entry_path(&self) -> Result<PathBuf, String> {
        Ok(self
            .config_home()?
            .join("autostart")
            .join(LINUX_DESKTOP_FILE_NAME))
    }

    fn darwin_entry_path(&self) -> Result<PathBuf, String> {
        Ok(self
            .home_dir()?
            .join("Library")
            .join("LaunchAgents")
            .join(MAC_PLIST_FILE_NAME))
    }

    pub fn status(&self) -> AutostartStatus {
        match Self::current_os() {
            "linux" => {
                let entry_path = match self.linux_entry_path() {
                    Ok(p) => p,
                    Err(reason) => {
                        return AutostartStatus {
                            supported: false,
                            reason,
                            ..Default::default()
                        };
                    }
                };
                let (exec_path, exec_err) = match default_resolve_executable() {
                    Ok(p) => (p, None),
                    Err(e) => (String::new(), Some(e)),
                };
                let mut st = AutostartStatus {
                    supported: exec_err.is_none(),
                    executable: exec_path,
                    entry_path: entry_path.to_string_lossy().into_owned(),
                    reason: exec_err.unwrap_or_default(),
                    ..Default::default()
                };
                match std::fs::read_to_string(&entry_path) {
                    Ok(text) => {
                        if is_linux_desktop_enabled(&text) {
                            st.enabled = true;
                            st.minimized = extract_desktop_exec_line(&text).contains("--minimized");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => st.reason = e.to_string(),
                }
                st
            }
            "darwin" => {
                let entry_path = match self.darwin_entry_path() {
                    Ok(p) => p,
                    Err(reason) => {
                        return AutostartStatus {
                            supported: false,
                            reason,
                            ..Default::default()
                        };
                    }
                };
                let (exec_path, exec_err) = match default_resolve_executable() {
                    Ok(p) => (p, None),
                    Err(e) => (String::new(), Some(e)),
                };
                let mut st = AutostartStatus {
                    supported: exec_err.is_none(),
                    executable: exec_path,
                    entry_path: entry_path.to_string_lossy().into_owned(),
                    reason: exec_err.unwrap_or_default(),
                    ..Default::default()
                };
                match std::fs::read_to_string(&entry_path) {
                    Ok(text) => {
                        st.enabled = true;
                        st.minimized = text.contains("<string>--minimized</string>");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => st.reason = e.to_string(),
                }
                st
            }
            "windows" => {
                let (exec_path, exec_err) = match default_resolve_executable() {
                    Ok(p) => (p, None),
                    Err(e) => (String::new(), Some(e)),
                };
                let mut st = AutostartStatus {
                    supported: exec_err.is_none(),
                    executable: exec_path,
                    entry_path: format!(r"{WINDOWS_RUN_KEY}\{WINDOWS_RUN_VALUE}"),
                    reason: exec_err.unwrap_or_default(),
                    ..Default::default()
                };
                if let Ok(out) = Command::new("reg.exe")
                    .args(["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE])
                    .output()
                {
                    if out.status.success() {
                        let s = String::from_utf8_lossy(&out.stdout);
                        if s.contains(WINDOWS_RUN_VALUE) {
                            st.enabled = true;
                            st.minimized = s.contains("--minimized");
                        }
                    }
                }
                st
            }
            other => AutostartStatus {
                supported: false,
                reason: format!("当前平台 ({other}) 暂不支持桌面开机自启动"),
                ..Default::default()
            },
        }
    }

    pub fn set(&self, enabled: bool, minimized: bool) -> Result<AutostartStatus, String> {
        match Self::current_os() {
            "linux" => {
                let entry_path = self.linux_entry_path()?;
                if !enabled {
                    match std::fs::remove_file(&entry_path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.to_string()),
                    }
                    return Ok(self.status());
                }
                let exec_path = default_resolve_executable()?;
                if exec_path.contains('\r') || exec_path.contains('\n') || exec_path.contains('\0')
                {
                    return Err("invalid executable path containing control characters".into());
                }
                let content = build_linux_desktop_file(&exec_path, minimized);
                if let Some(parent) = entry_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fileutil::write_private(&entry_path, content.as_bytes())
                    .map_err(|e| e.to_string())?;
                Ok(self.status())
            }
            "darwin" => {
                let entry_path = self.darwin_entry_path()?;
                if !enabled {
                    match std::fs::remove_file(&entry_path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.to_string()),
                    }
                    return Ok(self.status());
                }
                let exec_path = default_resolve_executable()?;
                if exec_path.contains('\r') || exec_path.contains('\n') || exec_path.contains('\0')
                {
                    return Err("invalid executable path containing control characters".into());
                }
                let content = build_macos_plist(&exec_path, minimized);
                if let Some(parent) = entry_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fileutil::write_private(&entry_path, content.as_bytes())
                    .map_err(|e| e.to_string())?;
                Ok(self.status())
            }
            "windows" => {
                if !enabled {
                    let exists = Command::new("reg.exe")
                        .args(["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if !exists {
                        return Ok(self.status());
                    }
                    let out = Command::new("reg.exe")
                        .args(["delete", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE, "/f"])
                        .output()
                        .map_err(|e| e.to_string())?;
                    if !out.status.success() {
                        let txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        return Err(if txt.is_empty() {
                            "failed to remove Windows startup registry entry".into()
                        } else {
                            txt
                        });
                    }
                    return Ok(self.status());
                }
                let exec_path = default_resolve_executable()?;
                let mut val = format!("\"{exec_path}\"");
                if minimized {
                    val.push_str(" --minimized");
                }
                let out = Command::new("reg.exe")
                    .args([
                        "add",
                        WINDOWS_RUN_KEY,
                        "/v",
                        WINDOWS_RUN_VALUE,
                        "/t",
                        "REG_SZ",
                        "/d",
                        &val,
                        "/f",
                    ])
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
                Ok(self.status())
            }
            other => Err(format!("当前平台 ({other}) 暂不支持桌面开机自启动")),
        }
    }
}

static DESKTOP_EXE_OVERRIDE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

pub fn set_desktop_executable_override(path: Option<String>) {
    if let Ok(mut guard) = DESKTOP_EXE_OVERRIDE.write() {
        *guard = path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
}

pub fn default_resolve_executable() -> Result<String, String> {
    if let Ok(appimage) = std::env::var("APPIMAGE") {
        let trimmed = appimage.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Ok(guard) = DESKTOP_EXE_OVERRIDE.read() {
        if let Some(ref desktop_exe) = *guard {
            if is_ephemeral_appimage_mount(desktop_exe) {
                return Err(format!(
                    "检测到临时 AppImage 挂载路径 ({desktop_exe})，请设置或保留 APPIMAGE 环境变量后再启用开机自启动"
                ));
            }
            return Ok(desktop_exe.clone());
        }
    }
    if let Ok(desktop_exe) = std::env::var("PRISMRAY_DESKTOP_EXECUTABLE") {
        let trimmed = desktop_exe.trim();
        if !trimmed.is_empty() {
            if is_ephemeral_appimage_mount(trimmed) {
                return Err(format!(
                    "检测到临时 AppImage 挂载路径 ({trimmed})，请设置或保留 APPIMAGE 环境变量后再启用开机自启动"
                ));
            }
            return Ok(trimmed.to_string());
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("无法解析可执行文件路径: {e}"))?;
    let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
    let resolved_str = resolved.to_string_lossy().into_owned();
    if is_ephemeral_appimage_mount(&resolved_str) {
        return Err(format!(
            "检测到临时 AppImage 挂载路径 ({resolved_str})，缺少 APPIMAGE 环境变量，无法写入持久自启动路径"
        ));
    }
    let base = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if base == "prismray-server" || base == "prismray-server.exe" {
        if let Some(dir) = resolved.parent() {
            let candidates: &[&str] = if cfg!(target_os = "windows") {
                &["prismray.exe", "PrismRay.exe"]
            } else {
                &["prismray", "PrismRay"]
            };
            for c in candidates {
                let p = dir.join(c);
                if p.is_file() {
                    return Ok(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    Ok(resolved_str)
}

fn is_ephemeral_appimage_mount(path: &str) -> bool {
    path.replace('\\', "/").starts_with("/tmp/.mount_")
}

fn escape_desktop_exec_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '"' | '$' | '`' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn build_linux_desktop_file(exec_path: &str, minimized: bool) -> String {
    let mut exec_line = escape_desktop_exec_arg(exec_path);
    if minimized {
        exec_line.push_str(" --minimized");
    }
    [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.0",
        "Name=PrismRay",
        "Comment=PrismRay Dual-Core Proxy Client",
        &format!("Exec={exec_line}"),
        "Icon=prismray",
        "Terminal=false",
        "StartupNotify=false",
        "X-GNOME-Autostart-enabled=true",
        "",
    ]
    .join("\n")
}

fn extract_desktop_exec_line(content: &str) -> &str {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Exec=") {
            return rest;
        }
    }
    ""
}

fn is_linux_desktop_enabled(content: &str) -> bool {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("Hidden=true")
            || trimmed.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
        {
            return false;
        }
    }
    !extract_desktop_exec_line(content).is_empty()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_macos_plist(exec_path: &str, minimized: bool) -> String {
    let escaped = xml_escape(exec_path);
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n<dict>\n");
    out.push_str(&format!(
        "  <key>Label</key>\n  <string>{MAC_LAUNCH_LABEL}</string>\n"
    ));
    out.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    out.push_str(&format!("    <string>{escaped}</string>\n"));
    if minimized {
        out.push_str("    <string>--minimized</string>\n");
    }
    out.push_str("  </array>\n  <key>RunAtLoad</key>\n  <true/>\n</dict>\n</plist>\n");
    let _ = Path::new(exec_path);
    out
}
