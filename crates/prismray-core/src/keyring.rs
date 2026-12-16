// SPDX-License-Identifier: MPL-2.0

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::{Command, Stdio};

use base64::{engine::general_purpose, Engine as _};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::fileutil;

const KEY_SIZE: usize = 32;

#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("keyring entry not found")]
    NotFound,
    #[error("invalid key length {0}: expected 32")]
    InvalidKeyLength(usize),
    #[error("no keyring backend available and fallback path is empty")]
    Unavailable,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("decode key: {0}")]
    Decode(String),
    #[error("os keyring command failed: {0}")]
    OsKeyring(String),
}

#[derive(Debug, Clone)]
pub struct KeyringOptions {
    pub service: String,
    pub account: String,
    pub fallback_path: Option<PathBuf>,
    pub disable_os_keyring: bool,
}

impl Default for KeyringOptions {
    fn default() -> Self {
        Self {
            service: "io.prismray.devicekey".to_string(),
            account: "default".to_string(),
            fallback_path: None,
            disable_os_keyring: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyringStore {
    service: String,
    account: String,
    fallback_path: Option<PathBuf>,
    disable_os: bool,
}

impl KeyringStore {
    pub fn new(opts: KeyringOptions) -> Self {
        let service = if opts.service.trim().is_empty() {
            "io.prismray.devicekey".to_string()
        } else {
            opts.service.trim().to_string()
        };
        let account = if opts.account.trim().is_empty() {
            "default".to_string()
        } else {
            opts.account.trim().to_string()
        };
        let env_file = std::env::var("PRISMRAY_KEYRING")
            .map(|v| v.trim().eq_ignore_ascii_case("file"))
            .unwrap_or(false);
        Self {
            service,
            account,
            fallback_path: opts.fallback_path,
            disable_os: opts.disable_os_keyring || env_file,
        }
    }

    pub fn derive(&self, suffix: &str) -> Self {
        let clean = if suffix.trim().is_empty() {
            "aux"
        } else {
            suffix.trim()
        };
        let fb = self.fallback_path.as_ref().map(|p| {
            let mut s = p.as_os_str().to_os_string();
            s.push(".");
            s.push(clean);
            PathBuf::from(s)
        });
        Self {
            service: self.service.clone(),
            account: format!("{}-{}", self.account, clean),
            fallback_path: fb,
            disable_os: self.disable_os,
        }
    }

    pub fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        if !self.disable_os && os_keyring_available() {
            if let Ok(key) = self.load_os() {
                return Ok(Some(key));
            }
        }
        self.load_fallback_file()
    }

    pub fn load_fallback_file(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        let Some(ref path) = self.fallback_path else {
            return Ok(None);
        };
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let key = unprotect_file_key(&raw)?;
                Ok(Some(key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KeyringError::Io(e)),
        }
    }

    pub fn save(&self, key: &[u8]) -> Result<(), KeyringError> {
        if key.len() != KEY_SIZE {
            return Err(KeyringError::InvalidKeyLength(key.len()));
        }
        if !self.disable_os && os_keyring_available() && self.save_os(key).is_ok() {
            if let Some(ref fb) = self.fallback_path {
                let _ = std::fs::remove_file(fb);
            }
            return Ok(());
        }
        let Some(ref path) = self.fallback_path else {
            return Err(KeyringError::Unavailable);
        };
        let encoded = protect_file_key(key)?;
        fileutil::write_private(path, encoded.as_bytes())?;
        Ok(())
    }

    pub fn load_or_create(&self) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
        if let Some(existing) = self.load()? {
            return Ok(existing);
        }
        let key = Zeroizing::new(random_bytes(KEY_SIZE));
        self.save(&key)?;
        Ok(key)
    }

    pub fn delete(&self) -> Result<(), KeyringError> {
        let mut first_err: Option<KeyringError> = None;
        if !self.disable_os && os_keyring_available() {
            if let Err(e) = self.delete_os() {
                if !matches!(e, KeyringError::NotFound) {
                    first_err = Some(e);
                }
            }
        }
        if let Some(ref path) = self.fallback_path {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound && first_err.is_none() {
                    first_err = Some(KeyringError::Io(e));
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn load_os(&self) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
        #[cfg(target_os = "linux")]
        {
            let out = Command::new("secret-tool")
                .args(["lookup", "service", &self.service, "account", &self.account])
                .output()?;
            if !out.status.success() {
                if out.status.code() == Some(1)
                    && out.stdout.iter().all(|b| b.is_ascii_whitespace())
                {
                    return Err(KeyringError::NotFound);
                }
                return Err(KeyringError::OsKeyring(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            decode_key_string(&String::from_utf8_lossy(&out.stdout))
        }
        #[cfg(target_os = "macos")]
        {
            let out = Command::new("security")
                .args([
                    "find-generic-password",
                    "-s",
                    &self.service,
                    "-a",
                    &self.account,
                    "-w",
                ])
                .output()?;
            if !out.status.success() {
                return Err(KeyringError::NotFound);
            }
            decode_key_string(&String::from_utf8_lossy(&out.stdout))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(KeyringError::NotFound)
        }
    }

    fn save_os(&self, key: &[u8]) -> Result<(), KeyringError> {
        let encoded = general_purpose::STANDARD_NO_PAD.encode(key);
        #[cfg(target_os = "linux")]
        {
            let mut child = Command::new("secret-tool")
                .args([
                    "store",
                    "--label",
                    "PrismRay Device Key",
                    "service",
                    &self.service,
                    "account",
                    &self.account,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(encoded.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(KeyringError::OsKeyring(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let mut child = Command::new("security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            let line = format!(
                "add-generic-password -U -s {:?} -a {:?} -w {:?}\n",
                self.service, self.account, encoded
            );
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(line.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(KeyringError::OsKeyring(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = encoded;
            Err(KeyringError::OsKeyring(
                "unsupported OS keyring".to_string(),
            ))
        }
    }

    fn delete_os(&self) -> Result<(), KeyringError> {
        #[cfg(target_os = "linux")]
        {
            let out = Command::new("secret-tool")
                .args(["clear", "service", &self.service, "account", &self.account])
                .output()?;
            if !out.status.success() {
                return Err(KeyringError::OsKeyring(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let out = Command::new("security")
                .args([
                    "delete-generic-password",
                    "-s",
                    &self.service,
                    "-a",
                    &self.account,
                ])
                .output()?;
            if !out.status.success() {
                return Err(KeyringError::NotFound);
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(KeyringError::NotFound)
        }
    }
}

pub fn resolve_desktop_keyring_account(mode: &str, db_path: &Path) -> String {
    if mode != "desktop" {
        return mode.to_string();
    }
    let clean_db = abs_clean_path(db_path);
    if let Some(cfg_dir) = user_config_dir() {
        let default_db = abs_clean_path(&cfg_dir.join("prismray").join("prismray.db"));
        if clean_db == default_db {
            return "desktop".to_string();
        }
    }
    let digest: [u8; 32] = Sha256::digest(clean_db.to_string_lossy().as_bytes()).into();
    format!("desktop-{}", hex::encode(&digest[..8]))
}

fn abs_clean_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    }
}

fn user_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(PathBuf::from)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(xdg));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
    }
}

fn os_keyring_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .map(|v| v.is_empty())
            .unwrap_or(true)
        {
            return false;
        }
        command_in_path("secret-tool")
    }
    #[cfg(target_os = "macos")]
    {
        command_in_path("security")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_in_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(name);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

fn decode_key_string(raw: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KeyringError::NotFound);
    }
    let key = general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| KeyringError::Decode(e.to_string()))?;
    if key.len() != KEY_SIZE {
        return Err(KeyringError::InvalidKeyLength(key.len()));
    }
    Ok(Zeroizing::new(key))
}

fn protect_file_key(key: &[u8]) -> Result<String, KeyringError> {
    Ok(format!(
        "{}\n",
        general_purpose::STANDARD_NO_PAD.encode(key)
    ))
}

fn unprotect_file_key(raw: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    let trimmed = raw.trim();
    let payload = trimmed.strip_prefix("dpapi:").unwrap_or(trimmed);
    decode_key_string(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn file_keyring_roundtrip_and_derive() {
        let dir = TempDir::new().unwrap();
        let store = KeyringStore::new(KeyringOptions {
            service: "io.prismray.test".into(),
            account: "desktop".into(),
            fallback_path: Some(dir.path().join(".device.key")),
            disable_os_keyring: true,
        });
        assert!(store.load().unwrap().is_none());
        let k1 = store.load_or_create().unwrap();
        let k2 = store.load_or_create().unwrap();
        assert_eq!(&k1[..], &k2[..]);

        let bio = store.derive("biometric");
        assert!(bio.load().unwrap().is_none());
        let bk = bio.load_or_create().unwrap();
        assert_ne!(&bk[..], &k1[..]);

        bio.delete().unwrap();
        assert!(bio.load().unwrap().is_none());
        assert!(store.load().unwrap().is_some());
    }
}
