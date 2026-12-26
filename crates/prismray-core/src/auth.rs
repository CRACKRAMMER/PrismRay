// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::crypto::{
    derive_argon2id, is_low_memory_host, password_verifier, random_bytes, random_url_token,
    unwrap_key, wrap_key, ACCOUNT_RECORD_KEY, DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_THREADS,
    DEFAULT_KDF_TIME, LOW_MEM_KDF_MEMORY_KIB, LOW_MEM_KDF_THREADS, LOW_MEM_KDF_TIME,
};
use crate::fileutil;
use crate::keyring::KeyringStore;
use crate::storage::Store;

pub const MODE_WEB: &str = "web";
pub const MODE_DESKTOP: &str = "desktop";
pub const MODE_ANDROID: &str = "android";

const SESSION_POLICY_KEY: &str = "security.session_policy";

#[derive(Debug, Clone, Default)]
pub struct SessionPolicyPatch {
    pub idle_lock_minutes: Option<i32>,
    pub auto_start_proxy_when_locked: Option<bool>,
    pub biometric_auto_prompt: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicyError {
    BadRequest(String),
    Internal(String),
}

impl AuthPolicyError {
    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(m) | Self::Internal(m) => m.as_str(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionPolicy {
    pub idle_lock_minutes: i32,
    pub auto_start_proxy_when_locked: bool,
    pub biometric_auto_prompt: bool,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_lock_minutes: 15,
            auto_start_proxy_when_locked: true,
            biometric_auto_prompt: true,
        }
    }
}

impl SessionPolicy {
    pub fn default_for_mode(mode: &str) -> Self {
        let mut pol = Self::default();
        if mode == MODE_DESKTOP || mode == MODE_ANDROID {
            pol.auto_start_proxy_when_locked = false;
        }
        pol
    }

    pub fn normalize(&mut self) {
        self.idle_lock_minutes = match self.idle_lock_minutes {
            0 | 5 | 15 | 30 | 60 => self.idle_lock_minutes,
            v if v < 0 => 0,
            v if v <= 10 => 5,
            v if v <= 22 => 15,
            v if v <= 45 => 30,
            _ => 60,
        };
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AccountRecord {
    #[serde(default)]
    salt: String,
    #[serde(default)]
    verifier: String,
    #[serde(default)]
    key_nonce: String,
    #[serde(default)]
    wrapped_key: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    kdf_memory: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    kdf_time: u32,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    kdf_threads: u8,
    #[serde(default, skip_serializing_if = "is_false")]
    biometric_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    biometric_nonce: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    biometric_wrapped_key: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

impl AccountRecord {
    fn kdf_params(&self) -> (u32, u32, u8) {
        (
            if self.kdf_memory == 0 {
                DEFAULT_KDF_MEMORY_KIB
            } else {
                self.kdf_memory
            },
            if self.kdf_time == 0 {
                DEFAULT_KDF_TIME
            } else {
                self.kdf_time
            },
            if self.kdf_threads == 0 {
                DEFAULT_KDF_THREADS
            } else {
                self.kdf_threads
            },
        )
    }
}

struct SessionEntry {
    expires: Instant,
    last_active: Instant,
}

struct IpRateLimit {
    failures: u32,
    retry_at: Option<Instant>,
    last_seen: Instant,
}

/// Simple synchronous counting semaphore so Argon2id runs outside `state` mutex without starving requests.
struct ArgonSemaphore {
    state: Mutex<usize>,
    cv: Condvar,
}

impl ArgonSemaphore {
    fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(permits.max(1)),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) -> ArgonPermit<'_> {
        let mut count = self.state.lock().unwrap();
        while *count == 0 {
            count = self.cv.wait(count).unwrap();
        }
        *count -= 1;
        ArgonPermit { sem: self }
    }
}

struct ArgonPermit<'a> {
    sem: &'a ArgonSemaphore,
}

impl Drop for ArgonPermit<'_> {
    fn drop(&mut self) {
        let mut count = self.sem.state.lock().unwrap();
        *count += 1;
        self.sem.cv.notify_one();
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuthOptions {
    pub mode: String,
    pub keyring: Option<KeyringStore>,
    pub bootstrap_override: String,
    pub runtime_singbox_config_path: Option<PathBuf>,
    pub appliance_key_path: Option<PathBuf>,
    pub low_memory: Option<bool>,
}

struct AuthState {
    policy: SessionPolicy,
    record: AccountRecord,
    record_gen: u64,
    data_key: Option<Zeroizing<[u8; 32]>>,
    ready: bool,
    unlocked: bool,
    ui_locked: bool,
    desktop_last_active: Instant,
    password_locked: bool,
    bootstrap: String,
    appliance_auto_unlock: bool,
    sessions: HashMap<String, SessionEntry>,
    ip_limits: HashMap<String, IpRateLimit>,
}

pub struct AuthManager {
    mode: String,
    low_memory: bool,
    store: Arc<Store>,
    keyring: Option<KeyringStore>,
    appliance_key_path: Option<PathBuf>,
    argon_sem: ArgonSemaphore,
    mutation_mu: Mutex<()>,
    state: Mutex<AuthState>,
    revoke_tx: watch::Sender<u64>,
}

impl AuthManager {
    pub fn new(store: Arc<Store>, opts: AuthOptions) -> Result<Self, String> {
        let mode = normalize_mode(&opts.mode).to_string();
        let low_memory = opts.low_memory.unwrap_or_else(is_low_memory_host);
        let sem_cap = if low_memory { 1 } else { 2 };

        let mut policy = SessionPolicy::default_for_mode(&mode);
        if let Ok(Some(mut saved)) = store.get_setting::<SessionPolicy>(SESSION_POLICY_KEY) {
            saved.normalize();
            policy = saved;
        }

        if mode == MODE_ANDROID {
            if let Some(ref kr) = opts.keyring {
                let _ = kr.derive("biometric").delete();
            }
        }

        let (revoke_tx, _) = watch::channel(0u64);
        let mut st = AuthState {
            policy: policy.clone(),
            record: AccountRecord::default(),
            record_gen: 0,
            data_key: None,
            ready: false,
            unlocked: false,
            ui_locked: false,
            desktop_last_active: Instant::now(),
            password_locked: false,
            bootstrap: String::new(),
            appliance_auto_unlock: false,
            sessions: HashMap::new(),
            ip_limits: HashMap::new(),
        };

        if let Some(mut rec) = store
            .get_setting::<AccountRecord>(ACCOUNT_RECORD_KEY)
            .map_err(|e| e.to_string())?
        {
            if mode == MODE_ANDROID && rec.biometric_enabled && rec.biometric_wrapped_key.is_empty()
            {
                rec.biometric_enabled = false;
                let _ = store.put_setting(ACCOUNT_RECORD_KEY, &rec);
            }
            st.record = rec;
            st.ready = true;
            st.password_locked = true;
            if mode == MODE_WEB {
                if let Some(ref ap_path) = opts.appliance_key_path {
                    if let Ok(raw_key) = read_appliance_key_file(ap_path) {
                        if store.unlock(&raw_key[..]).is_ok() {
                            st.data_key = Some(raw_key);
                            st.unlocked = true;
                            st.appliance_auto_unlock = true;
                            tracing::info!(
                                "unlocked web vault via local appliance key; Web UI login still required"
                            );
                        }
                    }
                }
            } else if (mode == MODE_DESKTOP || mode == MODE_ANDROID)
                && st.policy.auto_start_proxy_when_locked
            {
                if let Some(ref kr) = opts.keyring {
                    if let Ok(Some(auto_key)) = kr.derive("autostart").load() {
                        if auto_key.len() == 32 && store.unlock(&auto_key[..]).is_ok() {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&auto_key[..]);
                            st.data_key = Some(Zeroizing::new(arr));
                            st.unlocked = true;
                            st.ui_locked = true;
                        }
                    }
                }
            }
            return Ok(Self {
                mode,
                low_memory,
                store,
                keyring: opts.keyring,
                appliance_key_path: opts.appliance_key_path,
                argon_sem: ArgonSemaphore::new(sem_cap),
                mutation_mu: Mutex::new(()),
                state: Mutex::new(st),
                revoke_tx,
            });
        }

        if mode == MODE_DESKTOP || mode == MODE_ANDROID {
            let kr = opts
                .keyring
                .as_ref()
                .ok_or_else(|| format!("{mode} mode requires a keyring store"))?;
            let mut data_key = kr
                .load_or_create()
                .map_err(|e| format!("load device key: {e}"))?;
            if let Err(unlock_err) = store.unlock(&data_key[..]) {
                let mut recovered = false;
                if let Ok(Some(fb_key)) = kr.load_fallback_file() {
                    if store.unlock(&fb_key[..]).is_ok() {
                        data_key = fb_key;
                        let _ = kr.save(&data_key[..]);
                        recovered = true;
                        tracing::warn!("recovered desktop device key from fallback slot");
                    }
                }
                if !recovered {
                    let salvaged = store
                        .salvage_with_singbox_config(
                            &data_key[..],
                            opts.runtime_singbox_config_path.as_deref(),
                        )
                        .map_err(|se| {
                            format!(
                                "unlock store with device key: {unlock_err} (salvage failed: {se})"
                            )
                        })?;
                    store.unlock(&data_key[..]).map_err(|ue| {
                        format!("unlock store with device key after salvage: {ue}")
                    })?;
                    tracing::warn!(
                        recovered_nodes = salvaged.recovered_nodes,
                        deleted_nodes = salvaged.deleted_nodes,
                        deleted_inbounds = salvaged.deleted_inbounds,
                        reset_sub_urls = salvaged.reset_sub_urls,
                        backup = %salvaged.backup_path,
                        "recovered from device key mismatch by salvaging database"
                    );
                }
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&data_key[..32]);
            st.data_key = Some(Zeroizing::new(arr));
            st.ready = true;
            st.unlocked = true;
            st.password_locked = false;
            return Ok(Self {
                mode,
                low_memory,
                store,
                keyring: opts.keyring,
                appliance_key_path: opts.appliance_key_path,
                argon_sem: ArgonSemaphore::new(sem_cap),
                mutation_mu: Mutex::new(()),
                state: Mutex::new(st),
                revoke_tx,
            });
        }

        st.bootstrap = if !opts.bootstrap_override.is_empty() {
            opts.bootstrap_override
        } else {
            random_url_token(24)
        };
        Ok(Self {
            mode,
            low_memory,
            store,
            keyring: opts.keyring,
            appliance_key_path: opts.appliance_key_path,
            argon_sem: ArgonSemaphore::new(sem_cap),
            mutation_mu: Mutex::new(()),
            state: Mutex::new(st),
            revoke_tx,
        })
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn bootstrap_token(&self) -> String {
        self.state.lock().unwrap().bootstrap.clone()
    }

    pub fn status(&self) -> (bool, bool) {
        let st = self.state.lock().unwrap();
        (st.ready, st.unlocked)
    }

    pub fn password_locked(&self) -> bool {
        self.state.lock().unwrap().password_locked
    }

    pub fn biometric_enabled(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.password_locked && st.record.biometric_enabled
    }

    pub fn session_policy(&self) -> SessionPolicy {
        self.state.lock().unwrap().policy.clone()
    }

    pub fn set_session_policy(&self, next: SessionPolicy) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        self.apply_session_policy_locked(
            SessionPolicyPatch {
                idle_lock_minutes: Some(next.idle_lock_minutes),
                auto_start_proxy_when_locked: Some(next.auto_start_proxy_when_locked),
                biometric_auto_prompt: Some(next.biometric_auto_prompt),
            },
            "",
            "",
            false,
            false,
        )
        .map(|_| ())
        .map_err(|e| e.message().to_string())
    }

    pub fn update_session_policy(
        &self,
        patch: SessionPolicyPatch,
        current_password: &str,
        client_ip: &str,
    ) -> Result<SessionPolicy, AuthPolicyError> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        self.apply_session_policy_locked(patch, current_password, client_ip, true, true)
    }

    fn apply_session_policy_locked(
        &self,
        patch: SessionPolicyPatch,
        current_password: &str,
        client_ip: &str,
        strict_idle_validation: bool,
        sync_appliance_key: bool,
    ) -> Result<SessionPolicy, AuthPolicyError> {
        let (prev_policy, password_locked, data_key_opt, prev_appliance_flag) = {
            let st = self.state.lock().unwrap();
            (
                st.policy.clone(),
                st.password_locked,
                st.data_key.clone(),
                st.appliance_auto_unlock,
            )
        };

        let mut next = prev_policy.clone();
        if let Some(v) = patch.idle_lock_minutes {
            if strict_idle_validation {
                if !matches!(v, 0 | 5 | 15 | 30 | 60) {
                    return Err(AuthPolicyError::BadRequest(
                        "空闲自动上锁时长仅支持：关闭(0)、5、15、30 或 60 分钟".into(),
                    ));
                }
                if v > 0 && !password_locked {
                    return Err(AuthPolicyError::BadRequest(
                        "请先启用启动密码锁，再配置空闲自动上锁".into(),
                    ));
                }
            }
            next.idle_lock_minutes = v;
        }
        if let Some(v) = patch.biometric_auto_prompt {
            next.biometric_auto_prompt = v;
        }
        if let Some(v) = patch.auto_start_proxy_when_locked {
            next.auto_start_proxy_when_locked = v;
        }
        next.normalize();

        enum RollbackAction {
            None,
            DeleteAutostartKeyring,
            RestoreAutostartKeyring(Zeroizing<Vec<u8>>),
            RemoveApplianceFile(PathBuf),
            RestoreApplianceFile(PathBuf, Zeroizing<Vec<u8>>),
        }

        let mut rollback = RollbackAction::None;
        let mut next_appliance_flag = prev_appliance_flag;

        if sync_appliance_key
            && self.appliance_supported()
            && patch.auto_start_proxy_when_locked.is_some()
        {
            let want_auto = next.auto_start_proxy_when_locked;
            let ap_path = self.appliance_key_path.as_ref().unwrap();
            let prev_bytes = snapshot_appliance_key(ap_path).map_err(AuthPolicyError::Internal)?;
            next_appliance_flag = want_auto;
            if want_auto != prev_bytes.is_some() {
                if want_auto {
                    let dk = self
                        .verify_and_unwrap(current_password, client_ip)
                        .map_err(AuthPolicyError::BadRequest)?;
                    write_appliance_key_file(ap_path, &dk[..])
                        .map_err(AuthPolicyError::Internal)?;
                    rollback = RollbackAction::RemoveApplianceFile(ap_path.clone());
                } else {
                    if let Err(e) = std::fs::remove_file(ap_path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            return Err(AuthPolicyError::Internal(e.to_string()));
                        }
                    }
                    if let Some(bytes) = prev_bytes {
                        rollback = RollbackAction::RestoreApplianceFile(ap_path.clone(), bytes);
                    }
                }
            }
        } else if (self.mode == MODE_DESKTOP || self.mode == MODE_ANDROID)
            && password_locked
            && patch.auto_start_proxy_when_locked.is_some()
        {
            if let Some(ref kr) = self.keyring {
                let auto_kr = kr.derive("autostart");
                // A read error is not evidence of an empty slot. Preserve the old
                // key until we know how to roll back a failed settings write.
                let prev_auto = auto_kr.load().map_err(|e| {
                    AuthPolicyError::Internal(format!("read autostart keyring slot: {e}"))
                })?;
                if next.auto_start_proxy_when_locked {
                    let dk = data_key_opt.as_ref().ok_or_else(|| {
                        AuthPolicyError::BadRequest("configuration is locked".into())
                    })?;
                    auto_kr.save(&dk[..]).map_err(|e| {
                        AuthPolicyError::Internal(format!("save autostart keyring slot: {e}"))
                    })?;
                    rollback = match prev_auto {
                        Some(prev) => RollbackAction::RestoreAutostartKeyring(prev),
                        None => RollbackAction::DeleteAutostartKeyring,
                    };
                } else {
                    auto_kr.delete().map_err(|e| {
                        AuthPolicyError::Internal(format!("delete autostart keyring slot: {e}"))
                    })?;
                    if let Some(prev) = prev_auto {
                        rollback = RollbackAction::RestoreAutostartKeyring(prev);
                    }
                }
            }
        }

        if let Err(e) = self.store.put_setting(SESSION_POLICY_KEY, &next) {
            match rollback {
                RollbackAction::None => {}
                RollbackAction::DeleteAutostartKeyring => {
                    if let Some(ref kr) = self.keyring {
                        let _ = kr.derive("autostart").delete();
                    }
                }
                RollbackAction::RestoreAutostartKeyring(prev) => {
                    if let Some(ref kr) = self.keyring {
                        let _ = kr.derive("autostart").save(&prev[..]);
                    }
                }
                RollbackAction::RemoveApplianceFile(path) => {
                    let _ = std::fs::remove_file(path);
                }
                RollbackAction::RestoreApplianceFile(path, bytes) => {
                    let _ = fileutil::write_private(&path, &bytes);
                }
            }
            return Err(AuthPolicyError::Internal(e.to_string()));
        }

        let mut st = self.state.lock().unwrap();
        st.policy = next.clone();
        if sync_appliance_key
            && self.appliance_supported()
            && patch.auto_start_proxy_when_locked.is_some()
        {
            st.appliance_auto_unlock = next_appliance_flag;
        }
        Ok(next)
    }

    pub fn appliance_supported(&self) -> bool {
        self.mode == MODE_WEB && self.appliance_key_path.is_some()
    }

    pub fn appliance_auto_unlock_enabled(&self) -> bool {
        if self.mode != MODE_WEB {
            return false;
        }
        let Some(ref p) = self.appliance_key_path else {
            return false;
        };
        let flag = self.state.lock().unwrap().appliance_auto_unlock;
        flag || p.is_file()
    }

    pub fn set_appliance_auto_unlock(
        &self,
        enabled: bool,
        current_password: &str,
        client_ip: &str,
    ) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        if self.mode != MODE_WEB {
            return Err("appliance auto-unlock is only available in web mode".into());
        }
        let Some(ref key_path) = self.appliance_key_path else {
            return Err("appliance auto-unlock is only available in web mode".into());
        };
        let mut next_policy = self.state.lock().unwrap().policy.clone();
        next_policy.auto_start_proxy_when_locked = enabled;
        next_policy.normalize();

        if !enabled {
            let prev_bytes = snapshot_appliance_key(key_path)?;
            if let Err(e) = std::fs::remove_file(key_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e.to_string());
                }
            }
            if let Err(e) = self.store.put_setting(SESSION_POLICY_KEY, &next_policy) {
                if let Some(bytes) = prev_bytes {
                    let _ = fileutil::write_private(key_path, &bytes);
                }
                return Err(e.to_string());
            }
            let mut st = self.state.lock().unwrap();
            st.appliance_auto_unlock = false;
            st.policy = next_policy;
            return Ok(());
        }

        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        let prev_bytes = snapshot_appliance_key(key_path)?;
        write_appliance_key_file(key_path, &data_key[..])?;
        if let Err(e) = self.store.put_setting(SESSION_POLICY_KEY, &next_policy) {
            if let Some(bytes) = prev_bytes {
                let _ = fileutil::write_private(key_path, &bytes);
            } else {
                let _ = std::fs::remove_file(key_path);
            }
            return Err(e.to_string());
        }
        let mut st = self.state.lock().unwrap();
        st.appliance_auto_unlock = true;
        st.policy = next_policy;
        Ok(())
    }

    pub fn ui_locked(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if !st.password_locked {
            return false;
        }
        if !st.unlocked || st.ui_locked {
            return true;
        }
        if (self.mode == MODE_DESKTOP || self.mode == MODE_ANDROID)
            && st.policy.idle_lock_minutes > 0
        {
            let idle_limit = Duration::from_secs((st.policy.idle_lock_minutes as u64) * 60);
            if st.desktop_last_active.elapsed() > idle_limit {
                st.ui_locked = true;
                self.signal_revocation();
                return true;
            }
        }
        false
    }

    pub fn initialize(&self, password: &str, bootstrap: &str, trusted: bool) -> Result<(), String> {
        self.initialize_with_ip(password, bootstrap, trusted, "")
    }

    pub fn initialize_with_ip(
        &self,
        password: &str,
        bootstrap: &str,
        trusted: bool,
        client_ip: &str,
    ) -> Result<(), String> {
        if password.len() < 8 {
            return Err("管理密码至少需要 8 个字符".into());
        }
        let _mut_guard = self.mutation_mu.lock().unwrap();
        let data_key: Zeroizing<[u8; 32]> = {
            let mut st = self.state.lock().unwrap();
            let now = Instant::now();
            if !trusted {
                check_lockout(&st, client_ip, now)?;
            }
            if st.ready && (st.password_locked || !trusted) {
                return Err("already initialized".into());
            }
            if !st.ready
                && !trusted
                && !bool::from(bootstrap.as_bytes().ct_eq(st.bootstrap.as_bytes()))
            {
                record_failure(&mut st, client_ip, now);
                return Err("invalid initialization token".into());
            }
            if let Some(ref existing) = st.data_key {
                existing.clone()
            } else {
                let raw = random_bytes(32);
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                Zeroizing::new(arr)
            }
        };

        let rec = self.derive_record_unlocked(password, &data_key[..], self.low_memory)?;

        {
            let st = self.state.lock().unwrap();
            if st.ready && (st.password_locked || !trusted) {
                return Err("already initialized".into());
            }
        }
        self.store
            .put_setting(ACCOUNT_RECORD_KEY, &rec)
            .map_err(|e| e.to_string())?;
        if let Err(e) = self.store.unlock(&data_key[..]) {
            let _ = self.store.delete_setting(ACCOUNT_RECORD_KEY);
            return Err(e.to_string());
        }
        let want_appliance = {
            let mut st = self.state.lock().unwrap();
            st.data_key = Some(data_key.clone());
            st.record = rec;
            st.record_gen += 1;
            st.ready = true;
            st.unlocked = true;
            st.ui_locked = false;
            st.password_locked = true;
            st.bootstrap.clear();
            st.desktop_last_active = Instant::now();
            self.mode == MODE_WEB && st.policy.auto_start_proxy_when_locked
        };
        // Perform external keyring / disk cleanup outside `self.state` mutex so slow D-Bus/Keychain
        // IPC never stalls unrelated HTTP/WS authentication checks.
        if let Some(ref kr) = self.keyring {
            let _ = kr.delete();
        }
        if want_appliance {
            if let Some(ref ap_path) = self.appliance_key_path {
                if write_appliance_key_file(ap_path, &data_key[..]).is_ok() {
                    self.state.lock().unwrap().appliance_auto_unlock = true;
                }
            }
        }
        Ok(())
    }

    pub fn login(&self, password: &str, client_ip: &str) -> Result<String, String> {
        let (rec_snap, gen_snap) = {
            let mut st = self.state.lock().unwrap();
            if !st.ready {
                return Err("not initialized".into());
            }
            let now = Instant::now();
            prune_expired_sessions(&mut st, now);
            if !st.password_locked && st.unlocked {
                let token = random_url_token(32);
                insert_session_capped(&mut st, token.clone(), now);
                st.ui_locked = false;
                st.desktop_last_active = now;
                return Ok(token);
            }
            check_lockout(&st, client_ip, now)?;
            (st.record.clone(), st.record_gen)
        };

        let salt = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.salt)
            .map_err(|e| e.to_string())?;
        let (mem, iter, threads) = rec_snap.kdf_params();
        let master = {
            let _permit = self.argon_sem.acquire();
            {
                let st = self.state.lock().unwrap();
                if !st.ready {
                    return Err("not initialized".into());
                }
                if st.record_gen != gen_snap {
                    return Err("authentication state changed; please retry".into());
                }
                check_lockout(&st, client_ip, Instant::now())?;
            }
            derive_argon2id(password, &salt, mem, iter, threads).map_err(|e| e.to_string())?
        };

        let expected = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.verifier)
            .ok();
        let valid_pass = expected
            .as_deref()
            .map(|exp| bool::from(password_verifier(&master[..]).ct_eq(exp)))
            .unwrap_or(false);

        let (token, migrate_key) = {
            let _mut_guard = self.mutation_mu.lock().unwrap();
            {
                let mut st = self.state.lock().unwrap();
                if !st.ready {
                    return Err("not initialized".into());
                }
                if st.record_gen != gen_snap {
                    return Err("authentication state changed; please retry".into());
                }
                check_lockout(&st, client_ip, Instant::now())?;
                if !valid_pass {
                    record_failure(&mut st, client_ip, Instant::now());
                    return Err("invalid password".into());
                }
            }
            let nonce = general_purpose::STANDARD_NO_PAD
                .decode(&rec_snap.key_nonce)
                .map_err(|e| e.to_string())?;
            let wrapped = general_purpose::STANDARD_NO_PAD
                .decode(&rec_snap.wrapped_key)
                .map_err(|e| e.to_string())?;
            let data_key_vec = unwrap_key(&master[..], &nonce, &wrapped)
                .map_err(|e| format!("unlock configuration: {e}"))?;
            if data_key_vec.len() != 32 {
                return Err("unlock configuration: invalid key length".into());
            }
            let mut dk_arr = [0u8; 32];
            dk_arr.copy_from_slice(&data_key_vec[..]);
            let data_key = Zeroizing::new(dk_arr);

            self.store
                .unlock(&data_key[..])
                .map_err(|e| e.to_string())?;
            let token = random_url_token(32);
            let now = Instant::now();
            let mut st = self.state.lock().unwrap();
            st.data_key = Some(data_key.clone());
            prune_expired_sessions(&mut st, now);
            insert_session_capped(&mut st, token.clone(), now);
            st.ip_limits.remove(&normalize_rate_limit_key(client_ip));
            st.unlocked = true;
            st.ui_locked = false;
            st.desktop_last_active = now;
            let need_migrate = self.low_memory && mem > LOW_MEM_KDF_MEMORY_KIB;
            (token, if need_migrate { Some(data_key) } else { None })
        };

        if let Some(mk) = migrate_key {
            if let Ok(_mut_guard) = self.mutation_mu.try_lock() {
                if let Ok(mut migrated) = self.derive_record_unlocked(password, &mk[..], true) {
                    let bio_fields = {
                        let st = self.state.lock().unwrap();
                        if st.ready && st.record_gen == gen_snap {
                            Some((
                                st.record.biometric_enabled,
                                st.record.biometric_nonce.clone(),
                                st.record.biometric_wrapped_key.clone(),
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some((bio_en, bio_nonce, bio_wrap)) = bio_fields {
                        migrated.biometric_enabled = bio_en;
                        migrated.biometric_nonce = bio_nonce;
                        migrated.biometric_wrapped_key = bio_wrap;
                        if self
                            .store
                            .put_setting(ACCOUNT_RECORD_KEY, &migrated)
                            .is_ok()
                        {
                            let mut st = self.state.lock().unwrap();
                            if st.ready && st.record_gen == gen_snap {
                                st.record = migrated;
                                st.record_gen += 1;
                            }
                        }
                    }
                }
            }
        }
        Ok(token)
    }

    pub fn enable_password_lock(&self, password: &str) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        let (data_key, auto_start_when_locked) = {
            let st = self.state.lock().unwrap();
            if !st.unlocked {
                return Err("configuration is locked".into());
            }
            if st.password_locked {
                return Err("password lock is already enabled".into());
            }
            let dk = st
                .data_key
                .clone()
                .ok_or_else(|| "configuration is locked".to_string())?;
            (dk, st.policy.auto_start_proxy_when_locked)
        };
        let rec = self.derive_record_unlocked(password, &data_key[..], self.low_memory)?;

        let mut wrote_autostart = false;
        if auto_start_when_locked {
            if let Some(ref kr) = self.keyring {
                kr.derive("autostart")
                    .save(&data_key[..])
                    .map_err(|e| format!("save autostart keyring slot: {e}"))?;
                wrote_autostart = true;
            }
        }
        if let Some(ref kr) = self.keyring {
            if let Err(e) = kr.delete() {
                if wrote_autostart {
                    let _ = kr.derive("autostart").delete();
                }
                return Err(e.to_string());
            }
        }
        if let Err(e) = self.store.put_setting(ACCOUNT_RECORD_KEY, &rec) {
            if let Some(ref kr) = self.keyring {
                let _ = kr.save(&data_key[..]);
                if wrote_autostart {
                    let _ = kr.derive("autostart").delete();
                }
            }
            return Err(e.to_string());
        }
        {
            let mut st = self.state.lock().unwrap();
            st.record = rec;
            st.record_gen += 1;
            st.ready = true;
            st.password_locked = true;
            st.ui_locked = false;
            st.desktop_last_active = Instant::now();
            st.ip_limits.clear();
            st.sessions.clear();
            self.signal_revocation();
        }
        Ok(())
    }

    pub fn disable_password_lock(&self, password: &str, client_ip: &str) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        {
            let st = self.state.lock().unwrap();
            if self.mode == MODE_WEB || self.keyring.is_none() {
                return Err(format!(
                    "passwordless mode is not available in {} mode",
                    self.mode
                ));
            }
            if !st.password_locked {
                return Ok(());
            }
        }
        let data_key = self.verify_and_unwrap(password, client_ip)?;
        self.store
            .unlock(&data_key[..])
            .map_err(|e| e.to_string())?;
        if let Some(ref kr) = self.keyring {
            kr.save(&data_key[..]).map_err(|e| e.to_string())?;
        }
        if let Err(e) = self.store.delete_setting(ACCOUNT_RECORD_KEY) {
            if let Some(ref kr) = self.keyring {
                let _ = kr.delete();
            }
            return Err(e.to_string());
        }
        {
            let mut st = self.state.lock().unwrap();
            st.data_key = Some(data_key);
            st.record = AccountRecord::default();
            st.record_gen += 1;
            st.password_locked = false;
            st.unlocked = true;
            st.ui_locked = false;
            st.ready = true;
            st.desktop_last_active = Instant::now();
            st.ip_limits.clear();
        }
        if let Some(ref kr) = self.keyring {
            let _ = kr.derive("biometric").delete();
            let _ = kr.derive("autostart").delete();
        }
        Ok(())
    }

    pub fn set_biometric_unlock(
        &self,
        enabled: bool,
        current_password: &str,
        client_ip: &str,
    ) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        if self.mode == MODE_WEB || self.keyring.is_none() {
            return Err("biometric unlock is only available in desktop or android mode".into());
        }
        if self.mode == MODE_ANDROID && enabled {
            return Err("Android requires hardware Keystore biometric wrapping".into());
        }
        let bio_kr = self.keyring.as_ref().unwrap().derive("biometric");
        if !enabled {
            let mut rec = {
                let st = self.state.lock().unwrap();
                if !st.password_locked {
                    return Err("请先开启启动密码锁再启用生物信息解锁".into());
                }
                st.record.clone()
            };
            rec.biometric_enabled = false;
            rec.biometric_nonce.clear();
            rec.biometric_wrapped_key.clear();
            self.store
                .put_setting(ACCOUNT_RECORD_KEY, &rec)
                .map_err(|e| e.to_string())?;
            {
                let mut st = self.state.lock().unwrap();
                st.record = rec;
                st.record_gen += 1;
            }
            let _ = bio_kr.delete();
            return Ok(());
        }
        let mut rec = {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("请先开启启动密码锁再启用生物信息解锁".into());
            }
            st.record.clone()
        };
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        bio_kr
            .save(&data_key[..])
            .map_err(|e| format!("save biometric keyring slot: {e}"))?;
        rec.biometric_enabled = true;
        rec.biometric_nonce.clear();
        rec.biometric_wrapped_key.clear();
        if let Err(e) = self.store.put_setting(ACCOUNT_RECORD_KEY, &rec) {
            let _ = bio_kr.delete();
            return Err(e.to_string());
        }
        {
            let mut st = self.state.lock().unwrap();
            st.record = rec;
            st.record_gen += 1;
        }
        Ok(())
    }

    pub fn set_biometric_unlock_hardware(
        &self,
        enabled: bool,
        current_password: &str,
        client_ip: &str,
    ) -> Result<String, String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        if self.mode == MODE_WEB {
            return Err("biometric unlock is only available in desktop or android mode".into());
        }
        if let Some(ref kr) = self.keyring {
            let _ = kr.derive("biometric").delete();
        }
        if !enabled {
            let mut rec = {
                let st = self.state.lock().unwrap();
                if !st.password_locked {
                    return Err("请先开启启动密码锁再启用生物信息解锁".into());
                }
                st.record.clone()
            };
            rec.biometric_enabled = false;
            rec.biometric_nonce.clear();
            rec.biometric_wrapped_key.clear();
            self.store
                .put_setting(ACCOUNT_RECORD_KEY, &rec)
                .map_err(|e| e.to_string())?;
            {
                let mut st = self.state.lock().unwrap();
                st.record = rec;
                st.record_gen += 1;
            }
            return Ok(String::new());
        }
        let mut rec = {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("请先开启启动密码锁再启用生物信息解锁".into());
            }
            st.record.clone()
        };
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        let kek = Zeroizing::new(random_bytes(32));
        let (nonce, wrapped) = wrap_key(&kek[..], &data_key[..]).map_err(|e| e.to_string())?;

        rec.biometric_enabled = true;
        rec.biometric_nonce = general_purpose::STANDARD_NO_PAD.encode(&nonce);
        rec.biometric_wrapped_key = general_purpose::STANDARD_NO_PAD.encode(&wrapped);
        self.store
            .put_setting(ACCOUNT_RECORD_KEY, &rec)
            .map_err(|e| e.to_string())?;
        {
            let mut st = self.state.lock().unwrap();
            st.record = rec;
            st.record_gen += 1;
        }
        Ok(general_purpose::STANDARD_NO_PAD.encode(&kek[..]))
    }

    pub fn unlock_with_biometric_kek(&self, kek_b64: &str) -> Result<String, String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        if self.mode == MODE_WEB {
            return Err(format!(
                "biometric unlock is unavailable in {} mode",
                self.mode
            ));
        }
        let (bio_nonce, bio_wrapped) = {
            let st = self.state.lock().unwrap();
            if !st.ready || !st.password_locked || !st.record.biometric_enabled {
                return Err("biometric unlock is not enabled".into());
            }
            if st.record.biometric_nonce.is_empty() || st.record.biometric_wrapped_key.is_empty() {
                return Err("生物解锁凭据需要重新配置，请使用主密码登录并在设置中重新开启".into());
            }
            (
                st.record.biometric_nonce.clone(),
                st.record.biometric_wrapped_key.clone(),
            )
        };
        let kek = Zeroizing::new(
            general_purpose::STANDARD_NO_PAD
                .decode(kek_b64)
                .map_err(|_| "invalid hardware biometric key".to_string())?,
        );
        if kek.len() != 32 {
            return Err("invalid hardware biometric key".into());
        }
        let nonce = general_purpose::STANDARD_NO_PAD
            .decode(&bio_nonce)
            .map_err(|e| e.to_string())?;
        let wrapped = general_purpose::STANDARD_NO_PAD
            .decode(&bio_wrapped)
            .map_err(|e| e.to_string())?;
        let dk_vec = unwrap_key(&kek[..], &nonce, &wrapped)
            .map_err(|_| "biometric key verification failed".to_string())?;
        if dk_vec.len() != 32 {
            return Err("biometric key verification failed".into());
        }
        let mut dk = [0u8; 32];
        dk.copy_from_slice(&dk_vec[..]);
        let data_key = Zeroizing::new(dk);
        self.store
            .unlock(&data_key[..])
            .map_err(|e| format!("biometric key failed to unlock database: {e}"))?;
        let token = random_url_token(32);
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        st.data_key = Some(data_key);
        prune_expired_sessions(&mut st, now);
        insert_session_capped(&mut st, token.clone(), now);
        st.unlocked = true;
        st.ui_locked = false;
        st.desktop_last_active = now;
        st.ip_limits.clear();
        Ok(token)
    }

    pub fn unlock_with_biometric(&self) -> Result<String, String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        if self.mode == MODE_WEB || self.mode == MODE_ANDROID || self.keyring.is_none() {
            return Err(format!(
                "biometric keyring unlock is unavailable in {} mode",
                self.mode
            ));
        }
        {
            let st = self.state.lock().unwrap();
            if !st.ready || !st.password_locked || !st.record.biometric_enabled {
                return Err("biometric unlock is not enabled".into());
            }
        }
        let bio_kr = self.keyring.as_ref().unwrap().derive("biometric");
        let loaded = bio_kr
            .load()
            .map_err(|e| format!("load biometric key: {e}"))?;
        let Some(dk_vec) = loaded else {
            return Err("未找到系统生物解锁凭据，请使用主密码登录并在设置中重新开启".into());
        };
        if dk_vec.len() != 32 {
            return Err("未找到系统生物解锁凭据，请使用主密码登录并在设置中重新开启".into());
        }
        let mut dk = [0u8; 32];
        dk.copy_from_slice(&dk_vec[..]);
        let data_key = Zeroizing::new(dk);
        self.store
            .unlock(&data_key[..])
            .map_err(|e| format!("biometric key failed to unlock database: {e}"))?;
        let token = random_url_token(32);
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        st.data_key = Some(data_key);
        prune_expired_sessions(&mut st, now);
        insert_session_capped(&mut st, token.clone(), now);
        st.unlocked = true;
        st.ui_locked = false;
        st.desktop_last_active = now;
        st.ip_limits.clear();
        Ok(token)
    }

    pub fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
        client_ip: &str,
    ) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        let (bio_en, bio_nonce, bio_wrap) = {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("password lock is not enabled".into());
            }
            (
                st.record.biometric_enabled,
                st.record.biometric_nonce.clone(),
                st.record.biometric_wrapped_key.clone(),
            )
        };
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        let mut rec = self.derive_record_unlocked(new_password, &data_key[..], self.low_memory)?;
        rec.biometric_enabled = bio_en;
        rec.biometric_nonce = bio_nonce;
        rec.biometric_wrapped_key = bio_wrap;
        self.store
            .put_setting(ACCOUNT_RECORD_KEY, &rec)
            .map_err(|e| e.to_string())?;
        let mut st = self.state.lock().unwrap();
        st.data_key = Some(data_key);
        st.record = rec;
        st.record_gen += 1;
        st.sessions.clear();
        self.signal_revocation();
        Ok(())
    }

    pub fn issue_session(&self) -> Result<String, String> {
        let mut st = self.state.lock().unwrap();
        if !st.ready || !st.unlocked {
            return Err("configuration is locked".into());
        }
        let token = random_url_token(32);
        let now = Instant::now();
        prune_expired_sessions(&mut st, now);
        insert_session_capped(&mut st, token.clone(), now);
        st.ui_locked = false;
        st.desktop_last_active = now;
        Ok(token)
    }

    pub fn valid_with_activity(&self, token: &str, count_activity: bool) -> bool {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        let idle_mins = st.policy.idle_lock_minutes;
        let Some(sess) = st.sessions.get_mut(token) else {
            return false;
        };
        if now >= sess.expires {
            st.sessions.remove(token);
            return false;
        }
        if idle_mins > 0 {
            let idle_limit = Duration::from_secs((idle_mins as u64) * 60);
            if now.saturating_duration_since(sess.last_active) > idle_limit {
                st.sessions.remove(token);
                return false;
            }
        }
        if count_activity {
            sess.last_active = now;
        }
        true
    }

    pub fn touch_activity(&self, token: &str, trusted_desktop: bool) -> bool {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        if trusted_desktop {
            if st.password_locked && (!st.unlocked || st.ui_locked) {
                return false;
            }
            if st.password_locked && st.policy.idle_lock_minutes > 0 {
                let idle_limit = Duration::from_secs((st.policy.idle_lock_minutes as u64) * 60);
                if now.saturating_duration_since(st.desktop_last_active) > idle_limit {
                    st.ui_locked = true;
                    self.signal_revocation();
                    return false;
                }
            }
            st.desktop_last_active = now;
            return true;
        }
        let idle_mins = st.policy.idle_lock_minutes;
        let Some(sess) = st.sessions.get_mut(token) else {
            return false;
        };
        if now >= sess.expires {
            st.sessions.remove(token);
            return false;
        }
        if idle_mins > 0 {
            let idle_limit = Duration::from_secs((idle_mins as u64) * 60);
            if now.saturating_duration_since(sess.last_active) > idle_limit {
                st.sessions.remove(token);
                return false;
            }
        }
        sess.last_active = now;
        true
    }

    pub fn subscribe_revocation(&self) -> watch::Receiver<u64> {
        self.revoke_tx.subscribe()
    }

    pub fn lock_session(&self) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if !st.password_locked {
            return Err("password lock is not enabled".into());
        }
        st.sessions.clear();
        st.ui_locked = true;
        self.signal_revocation();
        Ok(())
    }

    pub fn logout(&self, token: &str) {
        let mut st = self.state.lock().unwrap();
        if st.sessions.remove(token).is_some() {
            self.signal_revocation();
        }
    }

    pub fn check_ip_rate_limit(&self, client_ip: &str) -> Result<(), String> {
        let st = self.state.lock().unwrap();
        check_lockout(&st, client_ip, Instant::now())
    }

    pub fn record_ip_failure(&self, client_ip: &str) {
        let mut st = self.state.lock().unwrap();
        record_failure(&mut st, client_ip, Instant::now());
    }

    pub fn clear_ip_rate_limit(&self, client_ip: &str) {
        let mut st = self.state.lock().unwrap();
        st.ip_limits.remove(&normalize_rate_limit_key(client_ip));
    }

    pub fn try_lock(&self) -> Result<(), String> {
        let _mut_guard = self.mutation_mu.lock().unwrap();
        {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("password lock is not enabled".into());
            }
        }
        self.store.lock();
        let mut st = self.state.lock().unwrap();
        st.sessions.clear();
        st.data_key = None;
        st.unlocked = false;
        st.ui_locked = true;
        st.record_gen += 1;
        self.signal_revocation();
        Ok(())
    }

    fn signal_revocation(&self) {
        let next = self.revoke_tx.borrow().wrapping_add(1);
        let _ = self.revoke_tx.send(next);
    }

    fn derive_record_unlocked(
        &self,
        password: &str,
        data_key: &[u8],
        low_mem: bool,
    ) -> Result<AccountRecord, String> {
        if password.len() < 8 {
            return Err("管理密码至少需要 8 个字符".into());
        }
        let salt = random_bytes(16);
        let (mem, iter, threads) = if low_mem {
            (
                LOW_MEM_KDF_MEMORY_KIB,
                LOW_MEM_KDF_TIME,
                LOW_MEM_KDF_THREADS,
            )
        } else {
            (
                DEFAULT_KDF_MEMORY_KIB,
                DEFAULT_KDF_TIME,
                DEFAULT_KDF_THREADS,
            )
        };
        let master = {
            let _permit = self.argon_sem.acquire();
            derive_argon2id(password, &salt, mem, iter, threads).map_err(|e| e.to_string())?
        };
        let (nonce, wrapped) = wrap_key(&master[..], data_key).map_err(|e| e.to_string())?;
        Ok(AccountRecord {
            salt: general_purpose::STANDARD_NO_PAD.encode(&salt),
            verifier: general_purpose::STANDARD_NO_PAD.encode(password_verifier(&master[..])),
            key_nonce: general_purpose::STANDARD_NO_PAD.encode(&nonce),
            wrapped_key: general_purpose::STANDARD_NO_PAD.encode(&wrapped),
            kdf_memory: mem,
            kdf_time: iter,
            kdf_threads: threads,
            ..Default::default()
        })
    }

    fn verify_and_unwrap(
        &self,
        password: &str,
        client_ip: &str,
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        let (rec_snap, gen_snap) = {
            let st = self.state.lock().unwrap();
            check_lockout(&st, client_ip, Instant::now())?;
            (st.record.clone(), st.record_gen)
        };
        let salt = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.salt)
            .map_err(|e| e.to_string())?;
        let (mem, iter, threads) = rec_snap.kdf_params();
        let master = {
            let _permit = self.argon_sem.acquire();
            {
                let st = self.state.lock().unwrap();
                if st.record_gen != gen_snap {
                    return Err("authentication state changed; please retry".into());
                }
                check_lockout(&st, client_ip, Instant::now())?;
            }
            derive_argon2id(password, &salt, mem, iter, threads).map_err(|e| e.to_string())?
        };
        let expected = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.verifier)
            .ok();
        let valid = expected
            .as_deref()
            .map(|exp| bool::from(password_verifier(&master[..]).ct_eq(exp)))
            .unwrap_or(false);
        {
            let mut st = self.state.lock().unwrap();
            if st.record_gen != gen_snap {
                return Err("authentication state changed; please retry".into());
            }
            check_lockout(&st, client_ip, Instant::now())?;
            if !valid {
                record_failure(&mut st, client_ip, Instant::now());
                return Err("invalid password".into());
            }
            st.ip_limits.remove(&normalize_rate_limit_key(client_ip));
        }
        let nonce = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.key_nonce)
            .map_err(|e| e.to_string())?;
        let wrapped = general_purpose::STANDARD_NO_PAD
            .decode(&rec_snap.wrapped_key)
            .map_err(|e| e.to_string())?;
        let plain = unwrap_key(&master[..], &nonce, &wrapped)
            .map_err(|e| format!("unlock configuration: {e}"))?;
        if plain.len() != 32 {
            return Err("unlock configuration: invalid key length".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&plain[..]);
        Ok(Zeroizing::new(arr))
    }
}

fn normalize_mode(mode: &str) -> &'static str {
    match mode {
        MODE_DESKTOP => MODE_DESKTOP,
        MODE_ANDROID => MODE_ANDROID,
        _ => MODE_WEB,
    }
}

fn normalize_rate_limit_key(client_ip: &str) -> String {
    let k = client_ip.trim();
    if k.is_empty() {
        "_local".into()
    } else {
        k.into()
    }
}

fn check_lockout(st: &AuthState, client_ip: &str, now: Instant) -> Result<(), String> {
    let key = normalize_rate_limit_key(client_ip);
    if let Some(lim) = st.ip_limits.get(&key) {
        if let Some(retry_at) = lim.retry_at {
            if now < retry_at {
                return Err("too many attempts; try again later".into());
            }
        }
    }
    Ok(())
}

fn record_failure(st: &mut AuthState, client_ip: &str, now: Instant) {
    let key = normalize_rate_limit_key(client_ip);
    if !st.ip_limits.contains_key(&key) && st.ip_limits.len() >= 256 {
        st.ip_limits.retain(|_, v| {
            let locked = v.retry_at.map(|r| now < r).unwrap_or(false);
            locked || now.saturating_duration_since(v.last_seen) <= Duration::from_secs(600)
        });
        while st.ip_limits.len() >= 256 {
            let victim = st
                .ip_limits
                .iter()
                .filter(|(_, v)| !v.retry_at.map(|r| now < r).unwrap_or(false))
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone());
            if let Some(vk) = victim {
                st.ip_limits.remove(&vk);
            } else {
                // Never evict actively locked IPs; refuse to expand table further under flood.
                return;
            }
        }
    }
    let lim = st.ip_limits.entry(key).or_insert(IpRateLimit {
        failures: 0,
        retry_at: None,
        last_seen: now,
    });
    lim.last_seen = now;
    lim.failures += 1;
    if lim.failures >= 5 {
        lim.retry_at = Some(now + Duration::from_secs(30));
        lim.failures = 0;
    }
}

const MAX_ACTIVE_SESSIONS: usize = 64;

fn insert_session_capped(st: &mut AuthState, token: String, now: Instant) {
    while st.sessions.len() >= MAX_ACTIVE_SESSIONS {
        let oldest = st
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.last_active)
            .map(|(k, _)| k.clone());
        let Some(k) = oldest else {
            break;
        };
        st.sessions.remove(&k);
    }
    st.sessions.insert(
        token,
        SessionEntry {
            expires: now + Duration::from_secs(12 * 3600),
            last_active: now,
        },
    );
}

fn prune_expired_sessions(st: &mut AuthState, now: Instant) {
    let idle_mins = st.policy.idle_lock_minutes;
    st.sessions.retain(|_, sess| {
        if now >= sess.expires {
            return false;
        }
        if idle_mins > 0 {
            let idle_limit = Duration::from_secs((idle_mins as u64) * 60);
            if now.saturating_duration_since(sess.last_active) > idle_limit {
                return false;
            }
        }
        true
    });
}

fn read_appliance_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("appliance key file must be a regular non-symlink file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err("appliance key file owner mismatch".into());
        }
        if (meta.mode() & 0o077) != 0 {
            return Err("appliance key file permissions are too permissive".into());
        }
    }
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
    if let Ok(decoded) = general_purpose::STANDARD_NO_PAD.decode(&trimmed) {
        if decoded.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            return Ok(Zeroizing::new(arr));
        }
    }
    if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        return Ok(Zeroizing::new(arr));
    }
    Err("invalid appliance key length".into())
}

fn snapshot_appliance_key(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => std::fs::read(path)
            .map(|bytes| Some(Zeroizing::new(bytes)))
            .map_err(|e| e.to_string()),
        Ok(_) => Err("appliance key file must be a regular non-symlink file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn write_appliance_key_file(path: &Path, key: &[u8]) -> Result<(), String> {
    let encoded = format!("{}\n", general_purpose::STANDARD_NO_PAD.encode(key));
    fileutil::write_private(path, encoded.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod r5_concurrency_tests {
    use super::*;
    use crate::keyring::{KeyringBackend, KeyringError};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    #[derive(Debug, Default)]
    struct MockKeyring {
        fail_load: AtomicBool,
        slots: Mutex<HashMap<(String, String), Vec<u8>>>,
        fail_save_for: Mutex<Option<String>>,
        fail_delete_for: Mutex<Option<String>>,
        pause_save_for: Mutex<Option<String>>,
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl MockKeyring {
        fn has_slot(&self, account: &str) -> bool {
            self.slots.lock().unwrap().keys().any(|(_, a)| a == account)
        }

        fn set_fail_save(&self, account: Option<&str>) {
            *self.fail_save_for.lock().unwrap() = account.map(str::to_string);
        }

        fn set_fail_delete(&self, account: Option<&str>) {
            *self.fail_delete_for.lock().unwrap() = account.map(str::to_string);
        }

        fn arm_save_pause(&self, account: &str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            *self.pause_save_for.lock().unwrap() = Some(account.to_string());
            *self.entered_tx.lock().unwrap() = Some(entered_tx);
            *self.release_rx.lock().unwrap() = Some(release_rx);
            (entered_rx, release_tx)
        }
    }

    impl KeyringBackend for MockKeyring {
        fn load(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
            if account == "default-autostart" && self.fail_load.load(Ordering::SeqCst) {
                return Err(KeyringError::OsKeyring(
                    "temporary test read failure".into(),
                ));
            }
            Ok(self
                .slots
                .lock()
                .unwrap()
                .get(&(service.to_string(), account.to_string()))
                .cloned()
                .map(Zeroizing::new))
        }

        fn save(&self, service: &str, account: &str, key: &[u8]) -> Result<(), KeyringError> {
            let should_pause = self
                .pause_save_for
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|a| a == account);
            if should_pause {
                *self.pause_save_for.lock().unwrap() = None;
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            if self
                .fail_save_for
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|a| a == account)
            {
                return Err(KeyringError::OsKeyring("injected save failure".into()));
            }
            self.slots
                .lock()
                .unwrap()
                .insert((service.to_string(), account.to_string()), key.to_vec());
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<(), KeyringError> {
            if self
                .fail_delete_for
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|a| a == account)
            {
                return Err(KeyringError::OsKeyring("injected delete failure".into()));
            }
            self.slots
                .lock()
                .unwrap()
                .remove(&(service.to_string(), account.to_string()));
            Ok(())
        }
    }

    fn new_desktop_auth(
        db_path: &Path,
        mock_kr: Arc<MockKeyring>,
    ) -> (Arc<Store>, Arc<AuthManager>) {
        let store = Arc::new(Store::open(db_path).expect("open store"));
        let kr = KeyringStore::with_backend("test.svc", "default", mock_kr);
        let auth = Arc::new(
            AuthManager::new(
                Arc::clone(&store),
                AuthOptions {
                    mode: MODE_DESKTOP.into(),
                    keyring: Some(kr),
                    low_memory: Some(true),
                    ..Default::default()
                },
            )
            .expect("init desktop auth"),
        );
        (store, auth)
    }

    #[test]
    fn r5_concurrent_policy_updates_merge_and_reads_never_block_on_keyring() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("r5_concurrent.db");
        let mock_kr = Arc::new(MockKeyring::default());
        let (_store, auth) = new_desktop_auth(&db, Arc::clone(&mock_kr));
        auth.enable_password_lock("StrongPass!123").unwrap();
        let tok = auth.issue_session().unwrap();

        let (entered_rx, release_tx) = mock_kr.arm_save_pause("default-autostart");

        // Thread 1 updates auto_start_proxy_when_locked=true (pauses inside keyring.save)
        let a1 = Arc::clone(&auth);
        let t1 = std::thread::spawn(move || {
            a1.update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(true),
                    ..Default::default()
                },
                "",
                "127.0.0.1",
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("thread 1 should enter keyring.save");

        // While keyring.save is blocked, unrelated reads and session validation MUST NOT stall.
        let read_done = Arc::new(AtomicBool::new(false));
        let a_read = Arc::clone(&auth);
        let rd = Arc::clone(&read_done);
        let tok_c = tok.clone();
        let t_read = std::thread::spawn(move || {
            assert!(a_read.valid_with_activity(&tok_c, false));
            let _ = a_read.session_policy();
            rd.store(true, Ordering::SeqCst);
        });
        t_read.join().unwrap();
        assert!(read_done.load(Ordering::SeqCst));

        // Thread 2 updates two OTHER fields concurrently; must serialize behind Thread 1 without lost updates.
        let a2 = Arc::clone(&auth);
        let t2 = std::thread::spawn(move || {
            a2.update_session_policy(
                SessionPolicyPatch {
                    idle_lock_minutes: Some(30),
                    biometric_auto_prompt: Some(false),
                    ..Default::default()
                },
                "",
                "127.0.0.1",
            )
        });

        let _ = release_tx.send(());
        let p1 = t1.join().unwrap().expect("t1 policy update");
        let p2 = t2.join().unwrap().expect("t2 policy update");
        assert!(p1.auto_start_proxy_when_locked);
        assert!(p2.auto_start_proxy_when_locked);
        assert_eq!(p2.idle_lock_minutes, 30);
        assert!(!p2.biometric_auto_prompt);
        assert!(mock_kr.has_slot("default-autostart"));

        // Verify persistence after simulated restart (new Store + AuthManager on same DB & keyring)
        drop(auth);
        let (_store2, auth2) = new_desktop_auth(&db, Arc::clone(&mock_kr));
        let reloaded = auth2.session_policy();
        assert!(reloaded.auto_start_proxy_when_locked);
        assert_eq!(reloaded.idle_lock_minutes, 30);
        assert!(!reloaded.biometric_auto_prompt);
        assert!(
            auth2.status().1,
            "auto-start keyring slot must unlock vault on restart"
        );
    }

    #[test]
    fn r5_keyring_save_and_delete_failures_preserve_memory_and_db_consistency() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("r5_kr_err.db");
        let mock_kr = Arc::new(MockKeyring::default());
        let (_store, auth) = new_desktop_auth(&db, Arc::clone(&mock_kr));
        auth.enable_password_lock("StrongPass!123").unwrap();

        // Fail autostart keyring save -> update_session_policy MUST fail and keep false in memory & DB.
        mock_kr.set_fail_save(Some("default-autostart"));
        let err = auth
            .update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(true),
                    idle_lock_minutes: Some(60),
                    ..Default::default()
                },
                "",
                "127.0.0.1",
            )
            .expect_err("keyring save failure must propagate");
        assert!(matches!(err, AuthPolicyError::Internal(_)));
        assert!(!auth.session_policy().auto_start_proxy_when_locked);
        assert_eq!(auth.session_policy().idle_lock_minutes, 15);
        assert!(!mock_kr.has_slot("default-autostart"));

        // Succeed enabling autostart, then fail delete -> must keep true in memory & DB.
        mock_kr.set_fail_save(None);
        auth.update_session_policy(
            SessionPolicyPatch {
                auto_start_proxy_when_locked: Some(true),
                ..Default::default()
            },
            "",
            "127.0.0.1",
        )
        .expect("enabling autostart should succeed");
        assert!(mock_kr.has_slot("default-autostart"));

        mock_kr.set_fail_delete(Some("default-autostart"));
        let del_err = auth
            .update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(false),
                    ..Default::default()
                },
                "",
                "127.0.0.1",
            )
            .expect_err("keyring delete failure must propagate");
        assert!(matches!(del_err, AuthPolicyError::Internal(_)));
        assert!(auth.session_policy().auto_start_proxy_when_locked);
        assert!(mock_kr.has_slot("default-autostart"));

        // Reload confirms persisted SQLite matches memory (true).
        drop(auth);
        let (_store2, auth2) = new_desktop_auth(&db, Arc::clone(&mock_kr));
        assert!(auth2.session_policy().auto_start_proxy_when_locked);
    }

    #[test]
    fn r5_enable_password_lock_rolls_back_when_autostart_keyring_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("r5_enable_lock.db");
        let mock_kr = Arc::new(MockKeyring::default());
        let (_store, auth) = new_desktop_auth(&db, Arc::clone(&mock_kr));

        // Pre-enable auto_start_proxy_when_locked before turning on password lock.
        auth.update_session_policy(
            SessionPolicyPatch {
                auto_start_proxy_when_locked: Some(true),
                ..Default::default()
            },
            "",
            "127.0.0.1",
        )
        .unwrap();

        mock_kr.set_fail_save(Some("default-autostart"));
        assert!(auth.enable_password_lock("StrongPass!123").is_err());
        assert!(
            !auth.password_locked(),
            "password lock must remain disabled if autostart keyring write failed"
        );
        assert!(mock_kr.has_slot("default"));
    }

    #[test]
    fn r5_web_appliance_auto_unlock_serializes_and_reloads_cleanly() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("r5_web.db");
        let ap_key = dir.path().join(".appliance.key");
        let store = Arc::new(Store::open(&db).unwrap());
        let auth = Arc::new(
            AuthManager::new(
                Arc::clone(&store),
                AuthOptions {
                    mode: MODE_WEB.into(),
                    appliance_key_path: Some(ap_key.clone()),
                    low_memory: Some(true),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let boot = auth.bootstrap_token();
        auth.initialize("StrongPass!123", &boot, false).unwrap();
        assert!(ap_key.is_file());
        assert!(auth.appliance_auto_unlock_enabled());

        // Disable via update_session_policy -> removes .appliance.key and persists false.
        let p = auth
            .update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(false),
                    idle_lock_minutes: Some(30),
                    ..Default::default()
                },
                "",
                "127.0.0.1",
            )
            .unwrap();
        assert!(!p.auto_start_proxy_when_locked);
        assert_eq!(p.idle_lock_minutes, 30);
        assert!(!ap_key.exists());
        assert!(!auth.appliance_auto_unlock_enabled());

        // Re-enable with wrong password must fail without writing file or mutating policy.
        assert!(auth
            .update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(true),
                    ..Default::default()
                },
                "WrongPass!",
                "127.0.0.1",
            )
            .is_err());
        assert!(!ap_key.exists());
        assert!(!auth.session_policy().auto_start_proxy_when_locked);

        // A directory at the key path is not an enabled, usable key.
        std::fs::create_dir(&ap_key).unwrap();
        assert!(auth
            .update_session_policy(
                SessionPolicyPatch {
                    auto_start_proxy_when_locked: Some(true),
                    ..Default::default()
                },
                "StrongPass!123",
                "127.0.0.1"
            )
            .is_err());
        assert!(!auth.session_policy().auto_start_proxy_when_locked);
        assert!(!auth.appliance_auto_unlock_enabled());
        std::fs::remove_dir(&ap_key).unwrap();

        // Re-enable with correct password writes .appliance.key and persists true.
        auth.update_session_policy(
            SessionPolicyPatch {
                auto_start_proxy_when_locked: Some(true),
                ..Default::default()
            },
            "StrongPass!123",
            "127.0.0.1",
        )
        .unwrap();
        assert!(ap_key.is_file());
        assert!(auth.appliance_auto_unlock_enabled());
        assert!(auth.session_policy().auto_start_proxy_when_locked);
    }

    #[test]
    fn r5_disable_password_lock_serialized_with_try_lock_never_desyncs_store() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("r5_disable_vs_lock.db");
        let mock_kr = Arc::new(MockKeyring::default());
        let (store, auth) = new_desktop_auth(&db, Arc::clone(&mock_kr));
        auth.enable_password_lock("StrongPass!123").unwrap();

        let (entered_rx, release_tx) = mock_kr.arm_save_pause("default");
        let a1 = Arc::clone(&auth);
        let t_disable =
            std::thread::spawn(move || a1.disable_password_lock("StrongPass!123", "127.0.0.1"));

        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("disable_password_lock should enter keyring.save");

        // Concurrent try_lock must wait behind mutation_mu instead of locking Store mid-disable.
        let a2 = Arc::clone(&auth);
        let t_lock = std::thread::spawn(move || a2.try_lock());
        std::thread::sleep(Duration::from_millis(50));
        let _ = release_tx.send(());

        t_disable
            .join()
            .unwrap()
            .expect("disable_password_lock should succeed");
        let lock_res = t_lock.join().unwrap();
        assert!(
            lock_res.is_err(),
            "try_lock after disable_password_lock must return Err(not enabled)"
        );
        assert!(!auth.password_locked());
        assert!(auth.status().1);
        assert!(
            store.unlocked(),
            "SQLite Store must remain unlocked when passwordless mode is active"
        );
    }

    #[test]
    fn appliance_snapshot_distinguishes_missing_from_unreadable() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("slot");
        assert!(snapshot_appliance_key(&path).unwrap().is_none());
        std::fs::create_dir(&path).unwrap();
        assert!(snapshot_appliance_key(&path).is_err());
    }

    #[test]
    fn policy_rollback_preserves_previous_autostart() {
        for read_failure in [false, true] {
            let dir = tempfile::TempDir::new().unwrap();
            let db = dir.path().join("review_tmp.db");
            let mock = Arc::new(MockKeyring::default());
            let (store, auth) = new_desktop_auth(&db, Arc::clone(&mock));
            auth.enable_password_lock("Only-For-Temporary-Test-1!")
                .unwrap();
            let set_auto = |value| SessionPolicyPatch {
                auto_start_proxy_when_locked: Some(value),
                ..Default::default()
            };
            auth.update_session_policy(set_auto(true), "", "127.0.0.1")
                .unwrap();
            assert!(mock.has_slot("default-autostart"));
            let sql = rusqlite::Connection::open(&db).unwrap();
            sql.execute_batch("CREATE TRIGGER review_refuse BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT,'simulated write failure'); END;").unwrap();
            mock.fail_load.store(read_failure, Ordering::SeqCst);
            assert!(auth
                .update_session_policy(set_auto(false), "", "127.0.0.1")
                .is_err());
            mock.fail_load.store(false, Ordering::SeqCst);
            let memory = auth.session_policy().auto_start_proxy_when_locked;
            sql.execute_batch("DROP TRIGGER review_refuse;").unwrap();
            drop(sql);
            drop(auth);
            drop(store);
            let (_, after) = new_desktop_auth(&db, Arc::clone(&mock));
            let reloaded = after.session_policy().auto_start_proxy_when_locked;
            let slot = mock.has_slot("default-autostart");
            let ready = after.status().1;
            assert!(
                memory && reloaded && slot && ready,
                "unsuccessful setting change did not preserve previous autostart state"
            );
        }
    }
}
