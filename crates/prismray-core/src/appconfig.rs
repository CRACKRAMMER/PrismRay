// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::fileutil;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse config: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub sing_box: SingBoxConfig,
    #[serde(default)]
    pub xray: XrayConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(skip)]
    runtime_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_allowed_origins")]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_server_port")]
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingBoxConfig {
    #[serde(default)]
    pub binary_path: String,
    #[serde(default = "default_singbox_config_path")]
    pub config_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mixed_listen: String,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_interface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tproxy_listen: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub tproxy_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_tun_stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns_listen: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dns_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub default_mark: u32,
    #[serde(default = "default_clash_api_port")]
    pub clash_api_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub clash_api_secret: String,
    #[serde(default = "default_ruleset_dir")]
    pub rule_set_dir: String,
    #[serde(default)]
    pub auto_update: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayConfig {
    #[serde(default)]
    pub binary_path: String,
    #[serde(default = "default_xray_config_path")]
    pub config_path: String,
    #[serde(default = "default_mixed_port")]
    pub socks_port: u16,
    #[serde(default = "default_stats_port")]
    pub stats_port: u16,
    #[serde(default = "default_true")]
    pub auto_update: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub database_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nodes_file: String,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn default_true() -> bool {
    true
}
fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_server_port() -> u16 {
    2178
}
fn default_singbox_config_path() -> String {
    "sing-box.json".to_string()
}
fn default_xray_config_path() -> String {
    "xray-sidecar.json".to_string()
}
fn default_mixed_port() -> u16 {
    10808
}
fn default_clash_api_port() -> u16 {
    9090
}
fn default_stats_port() -> u16 {
    10085
}
fn default_ruleset_dir() -> String {
    "rulesets".to_string()
}
fn default_db_path() -> String {
    "prismray.db".to_string()
}

fn default_allowed_origins() -> Vec<String> {
    let mut origins = vec![
        "tauri://localhost".to_string(),
        "http://tauri.localhost".to_string(),
        "https://tauri.localhost".to_string(),
    ];
    if std::env::var("PRISMRAY_DEV_CORS")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
    {
        origins.push("http://localhost:1420".to_string());
        origins.push("http://127.0.0.1:1420".to_string());
    }
    origins
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            allowed_origins: default_allowed_origins(),
            host: default_host(),
            port: default_server_port(),
        }
    }
}

impl Default for SingBoxConfig {
    fn default() -> Self {
        Self {
            binary_path: String::new(),
            config_path: default_singbox_config_path(),
            mixed_listen: String::new(),
            mixed_port: default_mixed_port(),
            default_interface: String::new(),
            tproxy_listen: String::new(),
            tproxy_port: 0,
            router_tun_stack: String::new(),
            dns_listen: String::new(),
            dns_port: 0,
            default_mark: 0,
            clash_api_port: default_clash_api_port(),
            clash_api_secret: String::new(),
            rule_set_dir: default_ruleset_dir(),
            auto_update: false,
        }
    }
}

impl Default for XrayConfig {
    fn default() -> Self {
        Self {
            binary_path: String::new(),
            config_path: default_xray_config_path(),
            socks_port: default_mixed_port(),
            stats_port: default_stats_port(),
            auto_update: true,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database_path: default_db_path(),
            nodes_file: default_db_path(),
        }
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        match std::fs::read(path) {
            Ok(data) => {
                cfg = serde_json::from_slice(&data)?;
                cfg.apply_defaults();
                Ok(cfg)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cfg.save(path)?;
                Ok(cfg)
            }
            Err(e) => Err(ConfigError::Io(e)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let data = serde_json::to_vec_pretty(self)?;
        fileutil::write_private(path, &data)?;
        Ok(())
    }

    pub fn apply_defaults(&mut self) {
        if self.server.host.is_empty() {
            self.server.host = default_host();
        }
        if self.server.port == 0 {
            self.server.port = default_server_port();
        }
        if self.sing_box.config_path.is_empty() {
            self.sing_box.config_path = default_singbox_config_path();
        }
        if self.sing_box.mixed_port == 0 {
            self.sing_box.mixed_port = if self.xray.socks_port != 0 {
                self.xray.socks_port
            } else {
                default_mixed_port()
            };
        }
        if self.sing_box.clash_api_port == 0 {
            self.sing_box.clash_api_port = default_clash_api_port();
        }
        if self.sing_box.rule_set_dir.is_empty() {
            self.sing_box.rule_set_dir = default_ruleset_dir();
        }
        if self.xray.config_path.is_empty() || self.xray.config_path == "xray.json" {
            self.xray.config_path = default_xray_config_path();
        }
        if self.xray.socks_port == 0 {
            self.xray.socks_port = self.sing_box.mixed_port;
        }
        if self.xray.stats_port == 0 {
            self.xray.stats_port = default_stats_port();
        }
        if self.storage.database_path.is_empty() {
            self.storage.database_path = if !self.storage.nodes_file.is_empty() {
                self.storage.nodes_file.clone()
            } else {
                default_db_path()
            };
        }
        if self.storage.nodes_file.is_empty() {
            self.storage.nodes_file = self.storage.database_path.clone();
        }
    }

    pub fn merge_stored(bootstrap: &Self, stored: &Self) -> Self {
        let mut merged = stored.clone();
        merged.server = bootstrap.server.clone();
        merged.storage = bootstrap.storage.clone();
        merged.runtime_dir = bootstrap.runtime_dir.clone();
        merged.sing_box.mixed_listen = bootstrap.sing_box.mixed_listen.clone();
        merged.sing_box.default_interface = bootstrap.sing_box.default_interface.clone();
        merged.sing_box.tproxy_listen = bootstrap.sing_box.tproxy_listen.clone();
        merged.sing_box.tproxy_port = bootstrap.sing_box.tproxy_port;
        merged.sing_box.router_tun_stack = bootstrap.sing_box.router_tun_stack.clone();
        merged.sing_box.dns_listen = bootstrap.sing_box.dns_listen.clone();
        merged.sing_box.dns_port = bootstrap.sing_box.dns_port;
        merged.sing_box.default_mark = bootstrap.sing_box.default_mark;
        merged.apply_defaults();
        merged
    }

    pub fn set_runtime_dir(&mut self, dir: impl Into<String>) {
        self.runtime_dir = dir.into().trim().to_string();
    }

    pub fn runtime_dir(&self) -> PathBuf {
        if !self.runtime_dir.is_empty() {
            return PathBuf::from(&self.runtime_dir);
        }
        self.data_dir()
    }

    pub fn data_dir(&self) -> PathBuf {
        let p = if !self.storage.database_path.is_empty() {
            &self.storage.database_path
        } else if !self.storage.nodes_file.is_empty() {
            &self.storage.nodes_file
        } else {
            return PathBuf::from(".");
        };
        Path::new(p)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn listen_addr(&self) -> String {
        let host = self
            .server
            .host
            .trim()
            .trim_matches(|c| c == '[' || c == ']');
        let host = if host.is_empty() { "127.0.0.1" } else { host };
        if host.contains(':') {
            format!("[{host}]:{}", self.server.port)
        } else {
            format!("{host}:{}", self.server.port)
        }
    }

    pub fn http_port(&self) -> u16 {
        if self.xray.socks_port != 0 {
            self.xray.socks_port.saturating_add(1)
        } else {
            self.sing_box.mixed_port.saturating_add(1)
        }
    }
}
