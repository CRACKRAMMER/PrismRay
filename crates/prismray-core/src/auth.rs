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

    pub fn set_session_policy(&self, mut next: SessionPolicy) -> Result<(), String> {
        next.normalize();
        self.store
            .put_setting(SESSION_POLICY_KEY, &next)
            .map_err(|e| e.to_string())?;
        let (password_locked, data_key_opt) = {
            let mut st = self.state.lock().unwrap();
            st.policy = next.clone();
            (st.password_locked, st.data_key.clone())
        };
        if (self.mode == MODE_DESKTOP || self.mode == MODE_ANDROID) && password_locked {
            if let Some(ref kr) = self.keyring {
                let auto_kr = kr.derive("autostart");
                if next.auto_start_proxy_when_locked {
                    if let Some(ref dk) = data_key_opt {
                        let _ = auto_kr.save(&dk[..]);
                    }
                } else {
                    let _ = auto_kr.delete();
                }
            }
        }
        Ok(())
    }

    pub fn appliance_supported(&self) -> bool {
        self.mode == MODE_WEB && self.appliance_key_path.is_some()
    }

    pub fn appliance_auto_unlock_enabled(&self) -> bool {
        let st = self.state.lock().unwrap();
        if self.mode != MODE_WEB {
            return false;
        }
        let Some(ref p) = self.appliance_key_path else {
            return false;
        };
        st.appliance_auto_unlock || p.is_file()
    }

    pub fn set_appliance_auto_unlock(
        &self,
        enabled: bool,
        current_password: &str,
        client_ip: &str,
    ) -> Result<(), String> {
        if self.mode != MODE_WEB {
            return Err("appliance auto-unlock is only available in web mode".into());
        }
        let Some(ref key_path) = self.appliance_key_path else {
            return Err("appliance auto-unlock is only available in web mode".into());
        };
        if !enabled {
            if let Err(e) = std::fs::remove_file(key_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e.to_string());
                }
            }
            let updated_policy = {
                let mut st = self.state.lock().unwrap();
                st.appliance_auto_unlock = false;
                st.policy.auto_start_proxy_when_locked = false;
                st.policy.clone()
            };
            let _ = self.store.put_setting(SESSION_POLICY_KEY, &updated_policy);
            return Ok(());
        }
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        write_appliance_key_file(key_path, &data_key[..])?;
        let updated_policy = {
            let mut st = self.state.lock().unwrap();
            st.appliance_auto_unlock = true;
            st.policy.auto_start_proxy_when_locked = true;
            st.policy.clone()
        };
        let _ = self.store.put_setting(SESSION_POLICY_KEY, &updated_policy);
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

        let want_appliance = {
            let mut st = self.state.lock().unwrap();
            if st.ready && (st.password_locked || !trusted) {
                return Err("already initialized".into());
            }
            self.store
                .put_setting(ACCOUNT_RECORD_KEY, &rec)
                .map_err(|e| e.to_string())?;
            self.store
                .unlock(&data_key[..])
                .map_err(|e| e.to_string())?;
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
            if let Ok(mut migrated) = self.derive_record_unlocked(password, &mk[..], true) {
                let mut st = self.state.lock().unwrap();
                if st.ready && st.record_gen == gen_snap {
                    migrated.biometric_enabled = st.record.biometric_enabled;
                    migrated.biometric_nonce = st.record.biometric_nonce.clone();
                    migrated.biometric_wrapped_key = st.record.biometric_wrapped_key.clone();
                    if self
                        .store
                        .put_setting(ACCOUNT_RECORD_KEY, &migrated)
                        .is_ok()
                    {
                        st.record = migrated;
                        st.record_gen += 1;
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

        if let Some(ref kr) = self.keyring {
            kr.delete().map_err(|e| e.to_string())?;
        }
        {
            let mut st = self.state.lock().unwrap();
            if !st.unlocked || st.data_key.is_none() {
                drop(st);
                if let Some(ref kr) = self.keyring {
                    let _ = kr.save(&data_key[..]);
                }
                return Err("configuration is locked".into());
            }
            if st.password_locked {
                drop(st);
                if let Some(ref kr) = self.keyring {
                    let _ = kr.save(&data_key[..]);
                }
                return Err("password lock is already enabled".into());
            }
            if let Err(e) = self.store.put_setting(ACCOUNT_RECORD_KEY, &rec) {
                drop(st);
                if let Some(ref kr) = self.keyring {
                    let _ = kr.save(&data_key[..]);
                }
                return Err(e.to_string());
            }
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
        if auto_start_when_locked {
            if let Some(ref kr) = self.keyring {
                let _ = kr.derive("autostart").save(&data_key[..]);
            }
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
        {
            let mut st = self.state.lock().unwrap();
            if !st.password_locked {
                return Ok(());
            }
            if let Err(e) = self.store.delete_setting(ACCOUNT_RECORD_KEY) {
                drop(st);
                if let Some(ref kr) = self.keyring {
                    let _ = kr.delete();
                }
                return Err(e.to_string());
            }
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
            {
                let mut st = self.state.lock().unwrap();
                if !st.password_locked {
                    return Err("请先开启启动密码锁再启用生物信息解锁".into());
                }
                let mut rec = st.record.clone();
                rec.biometric_enabled = false;
                rec.biometric_nonce.clear();
                rec.biometric_wrapped_key.clear();
                self.store
                    .put_setting(ACCOUNT_RECORD_KEY, &rec)
                    .map_err(|e| e.to_string())?;
                st.record = rec;
                st.record_gen += 1;
            }
            let _ = bio_kr.delete();
            return Ok(());
        }
        let gen_snap = {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("请先开启启动密码锁再启用生物信息解锁".into());
            }
            st.record_gen
        };
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        bio_kr
            .save(&data_key[..])
            .map_err(|e| format!("save biometric keyring slot: {e}"))?;
        {
            let mut st = self.state.lock().unwrap();
            if !st.password_locked || st.record_gen != gen_snap {
                drop(st);
                let _ = bio_kr.delete();
                return Err("authentication state changed; please retry".into());
            }
            let mut rec = st.record.clone();
            rec.biometric_enabled = true;
            rec.biometric_nonce.clear();
            rec.biometric_wrapped_key.clear();
            if let Err(e) = self.store.put_setting(ACCOUNT_RECORD_KEY, &rec) {
                drop(st);
                let _ = bio_kr.delete();
                return Err(e.to_string());
            }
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
            let mut st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("请先开启启动密码锁再启用生物信息解锁".into());
            }
            let mut rec = st.record.clone();
            rec.biometric_enabled = false;
            rec.biometric_nonce.clear();
            rec.biometric_wrapped_key.clear();
            self.store
                .put_setting(ACCOUNT_RECORD_KEY, &rec)
                .map_err(|e| e.to_string())?;
            st.record = rec;
            st.record_gen += 1;
            return Ok(String::new());
        }
        {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("请先开启启动密码锁再启用生物信息解锁".into());
            }
        }
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        let kek = Zeroizing::new(random_bytes(32));
        let (nonce, wrapped) = wrap_key(&kek[..], &data_key[..]).map_err(|e| e.to_string())?;

        let mut st = self.state.lock().unwrap();
        if !st.password_locked {
            return Err("请先开启启动密码锁再启用生物信息解锁".into());
        }
        let mut rec = st.record.clone();
        rec.biometric_enabled = true;
        rec.biometric_nonce = general_purpose::STANDARD_NO_PAD.encode(&nonce);
        rec.biometric_wrapped_key = general_purpose::STANDARD_NO_PAD.encode(&wrapped);
        self.store
            .put_setting(ACCOUNT_RECORD_KEY, &rec)
            .map_err(|e| e.to_string())?;
        st.record = rec;
        st.record_gen += 1;
        Ok(general_purpose::STANDARD_NO_PAD.encode(&kek[..]))
    }

    pub fn unlock_with_biometric_kek(&self, kek_b64: &str) -> Result<String, String> {
        let mut st = self.state.lock().unwrap();
        if self.mode == MODE_WEB {
            return Err(format!(
                "biometric unlock is unavailable in {} mode",
                self.mode
            ));
        }
        if !st.ready || !st.password_locked || !st.record.biometric_enabled {
            return Err("biometric unlock is not enabled".into());
        }
        if st.record.biometric_nonce.is_empty() || st.record.biometric_wrapped_key.is_empty() {
            return Err("生物解锁凭据需要重新配置，请使用主密码登录并在设置中重新开启".into());
        }
        let kek = Zeroizing::new(
            general_purpose::STANDARD_NO_PAD
                .decode(kek_b64)
                .map_err(|_| "invalid hardware biometric key".to_string())?,
        );
        if kek.len() != 32 {
            return Err("invalid hardware biometric key".into());
        }
        let nonce = general_purpose::STANDARD_NO_PAD
            .decode(&st.record.biometric_nonce)
            .map_err(|e| e.to_string())?;
        let wrapped = general_purpose::STANDARD_NO_PAD
            .decode(&st.record.biometric_wrapped_key)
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
        if self.mode == MODE_WEB || self.mode == MODE_ANDROID || self.keyring.is_none() {
            return Err(format!(
                "biometric keyring unlock is unavailable in {} mode",
                self.mode
            ));
        }
        let gen_snap = {
            let st = self.state.lock().unwrap();
            if !st.ready || !st.password_locked || !st.record.biometric_enabled {
                return Err("biometric unlock is not enabled".into());
            }
            st.record_gen
        };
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
        let mut st = self.state.lock().unwrap();
        if !st.ready
            || !st.password_locked
            || !st.record.biometric_enabled
            || st.record_gen != gen_snap
        {
            return Err("authentication state changed; please retry".into());
        }
        let token = random_url_token(32);
        let now = Instant::now();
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
        {
            let st = self.state.lock().unwrap();
            if !st.password_locked {
                return Err("password lock is not enabled".into());
            }
        }
        let data_key = self.verify_and_unwrap(current_password, client_ip)?;
        let mut rec = self.derive_record_unlocked(new_password, &data_key[..], self.low_memory)?;

        let mut st = self.state.lock().unwrap();
        if !st.password_locked {
            return Err("password lock is not enabled".into());
        }
        rec.biometric_enabled = st.record.biometric_enabled;
        rec.biometric_nonce = st.record.biometric_nonce.clone();
        rec.biometric_wrapped_key = st.record.biometric_wrapped_key.clone();
        self.store
            .put_setting(ACCOUNT_RECORD_KEY, &rec)
            .map_err(|e| e.to_string())?;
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
        let mut st = self.state.lock().unwrap();
        if !st.password_locked {
            return Err("password lock is not enabled".into());
        }
        st.sessions.clear();
        st.data_key = None;
        st.unlocked = false;
        st.ui_locked = true;
        st.record_gen += 1;
        self.store.lock();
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

fn write_appliance_key_file(path: &Path, key: &[u8]) -> Result<(), String> {
    let encoded = format!("{}\n", general_purpose::STANDARD_NO_PAD.encode(key));
    fileutil::write_private(path, encoded.as_bytes()).map_err(|e| e.to_string())
}
