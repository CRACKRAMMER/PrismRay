// SPDX-License-Identifier: MPL-2.0

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::{Command, Stdio};
use std::sync::Arc;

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

pub trait KeyringBackend: Send + Sync + std::fmt::Debug {
    fn load(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError>;
    fn save(&self, service: &str, account: &str, key: &[u8]) -> Result<(), KeyringError>;
    fn delete(&self, service: &str, account: &str) -> Result<(), KeyringError>;
}

#[derive(Debug, Clone)]
pub struct KeyringStore {
    service: String,
    account: String,
    fallback_path: Option<PathBuf>,
    disable_os: bool,
    backend: Option<Arc<dyn KeyringBackend>>,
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
            backend: None,
        }
    }

    pub fn with_backend(
        service: impl Into<String>,
        account: impl Into<String>,
        backend: Arc<dyn KeyringBackend>,
    ) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            fallback_path: None,
            disable_os: true,
            backend: Some(backend),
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
            backend: self.backend.clone(),
        }
    }

    pub fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        if let Some(ref b) = self.backend {
            return b.load(&self.service, &self.account);
        }
        if !self.disable_os && os_keyring_available() {
            match self.load_os() {
                Ok(key) => return Ok(Some(key)),
                Err(KeyringError::NotFound) => {}
                Err(e) => {
                    // Only fall back to the file key if one actually exists on disk;
                    // never swallow transient OS keyring errors into Ok(None), which would
                    // trigger destructive vault salvage or key regeneration.
                    if let Some(fb_key) = self.load_fallback_file()? {
                        return Ok(Some(fb_key));
                    }
                    return Err(e);
                }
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
        if let Some(ref b) = self.backend {
            return b.save(&self.service, &self.account, key);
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
        if let Some(ref b) = self.backend {
            return match b.delete(&self.service, &self.account) {
                Ok(()) | Err(KeyringError::NotFound) => Ok(()),
                Err(e) => Err(e),
            };
        }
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
            let bin = find_trusted_keyring_tool("secret-tool").ok_or_else(|| {
                KeyringError::OsKeyring("secret-tool not found in trusted paths".into())
            })?;
            let out = Command::new(bin)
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
            let bin = find_trusted_keyring_tool("security").ok_or_else(|| {
                KeyringError::OsKeyring("security not found in trusted paths".into())
            })?;
            let out = Command::new(bin)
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
                // macOS `security` exits with 44 (errSecItemNotFound) when the item does not exist.
                // Other non-zero exits (e.g. locked keychain or user denial) must fail closed.
                if out.status.code() == Some(44) {
                    return Err(KeyringError::NotFound);
                }
                return Err(KeyringError::OsKeyring(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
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
            let bin = find_trusted_keyring_tool("secret-tool").ok_or_else(|| {
                KeyringError::OsKeyring("secret-tool not found in trusted paths".into())
            })?;
            let mut child = Command::new(bin)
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
            let bin = find_trusted_keyring_tool("security").ok_or_else(|| {
                KeyringError::OsKeyring("security not found in trusted paths".into())
            })?;
            let mut child = Command::new(bin)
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
            let bin = find_trusted_keyring_tool("secret-tool").ok_or_else(|| {
                KeyringError::OsKeyring("secret-tool not found in trusted paths".into())
            })?;
            let out = Command::new(bin)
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
            let bin = find_trusted_keyring_tool("security").ok_or_else(|| {
                KeyringError::OsKeyring("security not found in trusted paths".into())
            })?;
            let out = Command::new(bin)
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
        find_trusted_keyring_tool("secret-tool").is_some()
    }
    #[cfg(target_os = "macos")]
    {
        find_trusted_keyring_tool("security").is_some()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn find_trusted_keyring_tool(name: &str) -> Option<String> {
    crate::tun::find_admin_tool(name)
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

#[cfg(windows)]
mod win_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut input = zeroize::Zeroizing::new(plain.to_vec());
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("CryptProtectData failed".into());
        }
        let res =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(res)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
        let mut input = cipher.to_vec();
        let in_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("CryptUnprotectData failed".into());
        }
        let slice =
            unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
        let res = slice.to_vec();
        zeroize::Zeroize::zeroize(slice);
        unsafe {
            LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(res)
    }
}

fn protect_file_key(key: &[u8]) -> Result<String, KeyringError> {
    #[cfg(windows)]
    {
        let blob = win_dpapi::protect(key).map_err(KeyringError::OsKeyring)?;
        return Ok(format!(
            "dpapi:{}\n",
            general_purpose::STANDARD_NO_PAD.encode(&blob)
        ));
    }
    #[cfg(not(windows))]
    {
        Ok(format!(
            "{}\n",
            general_purpose::STANDARD_NO_PAD.encode(key)
        ))
    }
}

fn unprotect_file_key(raw: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    let trimmed = raw.trim();
    if let Some(payload) = trimmed.strip_prefix("dpapi:") {
        #[cfg(windows)]
        {
            let blob = general_purpose::STANDARD_NO_PAD
                .decode(payload)
                .or_else(|_| general_purpose::STANDARD.decode(payload))
                .map_err(|e| KeyringError::Decode(e.to_string()))?;
            let plain = win_dpapi::unprotect(&blob).map_err(KeyringError::OsKeyring)?;
            if plain.len() != KEY_SIZE {
                return Err(KeyringError::InvalidKeyLength(plain.len()));
            }
            return Ok(Zeroizing::new(plain));
        }
        #[cfg(not(windows))]
        {
            return decode_key_string(payload);
        }
    }
    decode_key_string(trimmed)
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
