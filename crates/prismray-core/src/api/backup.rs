// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::appconfig::AppConfig;
use crate::config::models::{ListenConfig, Node};
use crate::crypto::{derive_argon2id, is_low_memory_host};
use crate::deserialize_null_default;
use crate::ruleset::{RoutingProfile, RuleSetSpec};
use crate::singbox::outbounds::validate_all_detours;
use crate::storage::{canonical_group_strategy, Group, RuleSetRecord, SubscriptionRecord};
use crate::xray::preferences::Preferences;

use super::recovery::{validate_https_probe_url, HealthSettings};
use super::routing::{
    sanitize_ruleset_path, sync_routing_from_preferences, validate_ruleset_url, RoutingProfileMeta,
    ACTIVE_PROFILE_SETTING_KEY,
};
use super::subscriptions::validate_subscription_regex;
use super::tools::is_valid_bind_host;
use super::{new_random_id, ApiError, ApiServer};

const ENCRYPTED_BACKUP_FORMAT: &str = "prismray-encrypted-backup";
const ENCRYPTED_BACKUP_VERSION: i32 = 5;
const ENCRYPTED_BACKUP_KDF: &str = "argon2id";
const ENCRYPTED_BACKUP_KDF_TIME: u32 = 3;
const ENCRYPTED_BACKUP_KDF_MEMORY: u32 = 64 * 1024;
const ENCRYPTED_BACKUP_KDF_THREADS: u32 = 2;

static BACKUP_ARGON_SEM: OnceLock<Semaphore> = OnceLock::new();

fn backup_argon_sem() -> &'static Semaphore {
    BACKUP_ARGON_SEM.get_or_init(|| {
        if is_low_memory_host() {
            Semaphore::new(1)
        } else {
            Semaphore::new(2)
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupNamedProfile {
    pub meta: RoutingProfileMeta,
    pub profile: RoutingProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    pub format: String,
    pub version: i32,
    pub kdf: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub kdf_time: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub kdf_memory: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub kdf_threads: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FullBackup {
    #[serde(default)]
    pub version: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub nodes: Vec<Node>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub listeners: Vec<ListenConfig>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub groups: Vec<Group>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub subscriptions: Vec<SubscriptionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_profile: Option<RoutingProfile>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub routing_profiles: Vec<BackupNamedProfile>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_profile_id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rule_sets: Vec<RuleSetSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferences: Option<Preferences>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthSettings>,
}

async fn encrypt_backup_payload(
    plaintext: Zeroizing<Vec<u8>>,
    passphrase: Zeroizing<String>,
) -> Result<EncryptedBackupEnvelope, ApiError> {
    if passphrase.chars().count() < 8 {
        return Err(ApiError::bad_request("加密口令至少需要 8 位字符"));
    }
    let _permit = backup_argon_sem()
        .acquire()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tokio::task::spawn_blocking(move || -> Result<EncryptedBackupEnvelope, ApiError> {
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let (kdf_time, kdf_mem, kdf_threads) = if is_low_memory_host() {
            (4u32, 16 * 1024u32, 1u32)
        } else {
            (
                ENCRYPTED_BACKUP_KDF_TIME,
                ENCRYPTED_BACKUP_KDF_MEMORY,
                ENCRYPTED_BACKUP_KDF_THREADS,
            )
        };
        let key = Zeroizing::new(
            derive_argon2id(&passphrase, &salt, kdf_mem, kdf_time, kdf_threads as u8)
                .map_err(|e| ApiError::internal(e.to_string()))?,
        );
        let cipher =
            Aes256Gcm::new_from_slice(&key[..]).map_err(|e| ApiError::internal(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let aad = format!("{ENCRYPTED_BACKUP_FORMAT}:v5");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(EncryptedBackupEnvelope {
            format: ENCRYPTED_BACKUP_FORMAT.into(),
            version: ENCRYPTED_BACKUP_VERSION,
            kdf: ENCRYPTED_BACKUP_KDF.into(),
            kdf_time,
            kdf_memory: kdf_mem,
            kdf_threads,
            salt: BASE64_STD.encode(salt),
            nonce: BASE64_STD.encode(nonce_bytes),
            ciphertext: BASE64_STD.encode(ciphertext),
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
}

async fn decrypt_backup_envelope(
    env: EncryptedBackupEnvelope,
    passphrase: Zeroizing<String>,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    if env.format != ENCRYPTED_BACKUP_FORMAT || env.version != ENCRYPTED_BACKUP_VERSION {
        return Err(ApiError::bad_request("unsupported encrypted backup format"));
    }
    if !env.kdf.trim().eq_ignore_ascii_case(ENCRYPTED_BACKUP_KDF) {
        return Err(ApiError::bad_request("unsupported backup KDF"));
    }
    if passphrase.trim().is_empty() {
        return Err(ApiError::bad_request(
            "encrypted backup requires passphrase",
        ));
    }
    let kdf_time = if env.kdf_time == 0 {
        ENCRYPTED_BACKUP_KDF_TIME
    } else {
        env.kdf_time
    };
    let kdf_mem = if env.kdf_memory == 0 {
        ENCRYPTED_BACKUP_KDF_MEMORY
    } else {
        env.kdf_memory
    };
    let kdf_threads = if env.kdf_threads == 0 {
        ENCRYPTED_BACKUP_KDF_THREADS
    } else {
        env.kdf_threads
    };
    let max_kdf_mem = if is_low_memory_host() {
        64 * 1024
    } else {
        256 * 1024
    };
    if !(1..=10).contains(&kdf_time)
        || !(8 * 1024..=max_kdf_mem).contains(&kdf_mem)
        || !(1..=8).contains(&kdf_threads)
    {
        return Err(ApiError::bad_request(
            "encrypted backup KDF parameters out of safe bounds",
        ));
    }
    let salt = BASE64_STD
        .decode(&env.salt)
        .map_err(|_| ApiError::bad_request("invalid encrypted backup salt"))?;
    if !(8..=64).contains(&salt.len()) {
        return Err(ApiError::bad_request("invalid encrypted backup salt"));
    }
    let nonce_bytes = BASE64_STD
        .decode(&env.nonce)
        .map_err(|_| ApiError::bad_request("invalid encrypted backup nonce"))?;
    if nonce_bytes.len() != 12 {
        return Err(ApiError::bad_request("invalid encrypted backup nonce"));
    }
    let ciphertext = BASE64_STD
        .decode(&env.ciphertext)
        .map_err(|_| ApiError::bad_request("invalid encrypted backup ciphertext"))?;
    if ciphertext.len() < 16 {
        return Err(ApiError::bad_request("invalid encrypted backup ciphertext"));
    }

    let _permit = backup_argon_sem()
        .acquire()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tokio::task::spawn_blocking(move || -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let key = Zeroizing::new(
            derive_argon2id(&passphrase, &salt, kdf_mem, kdf_time, kdf_threads as u8)
                .map_err(|e| ApiError::internal(e.to_string()))?,
        );
        let cipher =
            Aes256Gcm::new_from_slice(&key[..]).map_err(|e| ApiError::internal(e.to_string()))?;
        let aad = format!("{ENCRYPTED_BACKUP_FORMAT}:v5");
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| ApiError::bad_request("口令错误或加密备份文件已损坏"))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
}

#[derive(Deserialize)]
struct BackupWrapperProbe {
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    envelope: Option<EncryptedBackupEnvelope>,
    #[serde(default)]
    format: String,
    #[serde(default)]
    version: i32,
    #[serde(default)]
    kdf: String,
    #[serde(default)]
    kdf_time: u32,
    #[serde(default)]
    kdf_memory: u32,
    #[serde(default)]
    kdf_threads: u32,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    ciphertext: String,
}

async fn unwrap_backup_payload(
    raw: &[u8],
    header_passphrase: &str,
) -> Result<(Zeroizing<Vec<u8>>, bool), ApiError> {
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|s| &raw[s..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("empty backup payload"));
    }
    if let Ok(wrapper) = serde_json::from_slice::<BackupWrapperProbe>(trimmed) {
        if let Some(env) = wrapper.envelope {
            if env.format == ENCRYPTED_BACKUP_FORMAT {
                let pass = Zeroizing::new(if wrapper.passphrase.is_empty() {
                    header_passphrase.to_string()
                } else {
                    wrapper.passphrase
                });
                let plain = decrypt_backup_envelope(env, pass).await?;
                return Ok((plain, true));
            }
        }
        if wrapper.format == ENCRYPTED_BACKUP_FORMAT && wrapper.version == ENCRYPTED_BACKUP_VERSION
        {
            let env = EncryptedBackupEnvelope {
                format: wrapper.format,
                version: wrapper.version,
                kdf: wrapper.kdf,
                kdf_time: wrapper.kdf_time,
                kdf_memory: wrapper.kdf_memory,
                kdf_threads: wrapper.kdf_threads,
                salt: wrapper.salt,
                nonce: wrapper.nonce,
                ciphertext: wrapper.ciphertext,
            };
            let plain =
                decrypt_backup_envelope(env, Zeroizing::new(header_passphrase.to_string())).await?;
            return Ok((plain, true));
        }
    }
    Ok((Zeroizing::new(trimmed.to_vec()), false))
}

fn is_safe_ruleset_ident(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && !trimmed.contains('\0')
}

fn validate_backup_subscriptions(subs: &[SubscriptionRecord]) -> Result<(), ApiError> {
    for sub in subs {
        let u = url::Url::parse(sub.url.trim()).map_err(|_| {
            ApiError::bad_request(format!("invalid subscription url {:?}", sub.url))
        })?;
        if u.scheme() != "http" && u.scheme() != "https" {
            return Err(ApiError::bad_request(format!(
                "subscription url must use http or https: {:?}",
                sub.url
            )));
        }
        validate_subscription_regex(&sub.include_regex).map_err(ApiError::bad_request)?;
        validate_subscription_regex(&sub.exclude_regex).map_err(ApiError::bad_request)?;
    }
    Ok(())
}

fn validate_backup_listener_ports(
    listeners: &[ListenConfig],
    cfg_snap: Option<&AppConfig>,
) -> Result<(), ApiError> {
    let mut used_binds: HashSet<(String, i32)> = HashSet::new();
    let mut used_enabled_ports: HashSet<i32> = HashSet::new();
    for l in listeners {
        if !(1..=65535).contains(&l.port) {
            return Err(ApiError::bad_request(format!(
                "invalid listener port {}",
                l.port
            )));
        }
        if !is_valid_bind_host(&l.address) {
            return Err(ApiError::bad_request(format!(
                "invalid listener bind address {:?}",
                l.address
            )));
        }
        if !used_binds.insert((l.address.trim().to_ascii_lowercase(), l.port)) {
            return Err(ApiError::bad_request(format!(
                "duplicate listener bind {}:{}",
                l.address, l.port
            )));
        }
        if l.enabled {
            if !used_enabled_ports.insert(l.port) {
                return Err(ApiError::bad_request(format!(
                    "duplicate enabled listener port {}",
                    l.port
                )));
            }
            if let Some(c) = cfg_snap {
                let reserved = [
                    c.server.port as i32,
                    c.sing_box.mixed_port as i32,
                    c.sing_box.clash_api_port as i32,
                    c.xray.socks_port as i32,
                    c.xray.stats_port as i32,
                    c.sing_box.tproxy_port as i32,
                    c.sing_box.dns_port as i32,
                ];
                if l.port > 0 && reserved.contains(&l.port) {
                    return Err(ApiError::bad_request(format!(
                        "listener port {} conflicts with core service port",
                        l.port
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_full_backup(b: &mut FullBackup) -> Result<(), ApiError> {
    if b.version != 3 && b.version != 4 {
        return Err(ApiError::bad_request(
            "unsupported backup version (expected 3 or 4)",
        ));
    }
    if let Some(ref prefs) = b.preferences {
        prefs.validate().map_err(ApiError::bad_request)?;
    }
    if let Some(ref health) = b.health {
        if !health.url.is_empty() {
            validate_https_probe_url(&health.url).map_err(ApiError::bad_request)?;
            if health.interval_seconds != 0 && health.interval_seconds < 15 {
                return Err(ApiError::bad_request("health interval must be >= 15s"));
            }
        }
    }
    validate_backup_subscriptions(&b.subscriptions)?;
    for l in &mut b.listeners {
        if let Some(ref mut pol) = l.routing_policy {
            pol.normalize_and_validate()
                .map_err(ApiError::bad_request)?;
        }
    }
    Ok(())
}

struct BackupRollbackSnapshot {
    nodes: Vec<Node>,
    listeners: Vec<ListenConfig>,
    groups: Vec<Group>,
    subs: Vec<SubscriptionRecord>,
    rule_sets: Vec<RuleSetRecord>,
    routing: RoutingProfile,
    profile_metas: Vec<RoutingProfileMeta>,
    active_profile_id: String,
    profile_docs: HashMap<String, RoutingProfile>,
    prefs: Option<Value>,
    health: Option<Value>,
}

impl ApiServer {
    fn build_full_backup(&self, include: &[String]) -> Result<FullBackup, String> {
        let inc: HashSet<String> = include
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let include_all = inc.is_empty();
        let want = |keys: &[&str]| include_all || keys.iter().any(|k| inc.contains(*k));

        let mut payload = FullBackup {
            version: 4,
            ..Default::default()
        };
        if want(&["nodes"]) {
            payload.nodes = self.store.list_nodes();
        }
        if want(&["listeners"]) {
            payload.listeners = self.store.list_listeners();
        }
        if want(&["groups"]) {
            payload.groups = self.store.list_groups().map_err(|e| e.to_string())?;
        }
        if want(&["subscriptions", "subs"]) {
            payload.subscriptions = self.store.list_subscriptions().map_err(|e| e.to_string())?;
        }
        if want(&["routing", "routing_profile", "dns"]) {
            payload.routing_profile = Some(self.routing_profile()?);
            payload.rule_sets = self.effective_rule_sets()?;
            if let Ok(metas) = self.list_profile_metas() {
                if !metas.is_empty() {
                    let mut named = Vec::with_capacity(metas.len());
                    for m in metas {
                        let doc = self
                            .routing_profile_by_id(&m.id)
                            .unwrap_or_else(|_| RoutingProfile::default_profile());
                        named.push(BackupNamedProfile {
                            meta: m,
                            profile: doc,
                        });
                    }
                    payload.routing_profiles = named;
                    payload.active_profile_id = self.active_routing_profile_id();
                }
            }
        }
        if want(&["settings", "preferences", "health"]) {
            if let Ok(prefs) = self.preferences() {
                payload.preferences = Some(prefs);
            }
            if let Ok(health) = self.health_settings() {
                payload.health = Some(health);
            }
        }
        Ok(payload)
    }

    fn capture_backup_rollback(&self) -> BackupRollbackSnapshot {
        let profile_metas = self.list_profile_metas().unwrap_or_default();
        let mut profile_docs = HashMap::new();
        for m in &profile_metas {
            if let Ok(doc) = self.routing_profile_by_id(&m.id) {
                profile_docs.insert(m.id.clone(), doc);
            }
        }
        BackupRollbackSnapshot {
            nodes: self.store.list_nodes(),
            listeners: self.store.list_listeners(),
            groups: self.store.list_groups().unwrap_or_default(),
            subs: self.store.list_subscriptions().unwrap_or_default(),
            rule_sets: self.store.list_rule_sets().unwrap_or_default(),
            routing: self
                .routing_profile()
                .unwrap_or_else(|_| RoutingProfile::default_profile()),
            profile_metas,
            active_profile_id: self.active_routing_profile_id(),
            profile_docs,
            prefs: self
                .store
                .get_setting::<Value>("app.preferences")
                .ok()
                .flatten(),
            health: self
                .store
                .get_setting::<Value>("health.settings")
                .ok()
                .flatten(),
        }
    }

    fn apply_backup_rollback(&self, snap: BackupRollbackSnapshot) {
        let _ = self.store.restore(&snap.nodes, &snap.listeners);
        let _ = self.store.replace_groups(&snap.groups);
        if let Ok(cur_subs) = self.store.list_subscriptions() {
            for sub in cur_subs {
                let _ = self.store.delete_subscription(&sub.id);
            }
        }
        for sub in &snap.subs {
            let _ = self.store.save_subscription(sub);
        }
        if let Ok(cur_rs) = self.store.list_rule_sets() {
            for rs in cur_rs {
                let _ = self.store.delete_rule_set(&rs.id);
            }
        }
        for rs in snap.rule_sets {
            let _ = self.store.save_rule_set(rs);
        }
        if let Ok(cur_metas) = self.list_profile_metas() {
            for m in cur_metas {
                if !snap.profile_docs.contains_key(&m.id) {
                    let _ = self.store.delete_routing_profile(&m.id);
                }
            }
        }
        for (id, doc) in snap.profile_docs {
            let _ = self.save_routing_profile_by_id(&id, doc);
        }
        if !snap.profile_metas.is_empty() {
            let _ = self.save_profile_metas(&snap.profile_metas);
        }
        self.set_active_routing_profile_id(&snap.active_profile_id);
        let _ = self
            .store
            .put_setting(ACTIVE_PROFILE_SETTING_KEY, &snap.active_profile_id);
        let _ = self.save_routing_profile(snap.routing);
        self.invalidate_routing_profile_cache();
        match snap.prefs {
            Some(v) => {
                let _ = self.store.put_setting("app.preferences", &v);
            }
            None => {
                let _ = self.store.delete_setting("app.preferences");
            }
        }
        match snap.health {
            Some(v) => {
                let _ = self.store.put_setting("health.settings", &v);
            }
            None => {
                let _ = self.store.delete_setting("health.settings");
            }
        }
    }
}

#[derive(Deserialize, Default)]
pub struct BackupGetQuery {
    #[serde(default)]
    include: String,
}

pub async fn handle_get_backup(
    State(s): State<Arc<ApiServer>>,
    Query(q): Query<BackupGetQuery>,
) -> Result<Response, ApiError> {
    let include: Vec<String> = if q.include.trim().is_empty() {
        Vec::new()
    } else {
        q.include.split(',').map(|p| p.to_string()).collect()
    };
    let payload = s.build_full_backup(&include).map_err(ApiError::internal)?;
    let body = serde_json::to_vec(&payload).map_err(|e| ApiError::internal(e.to_string()))?;
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"attachment; filename="prismray-backup-v4.json""#),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub struct BackupExportReq {
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    allow_plaintext: bool,
}

pub async fn handle_backup_export(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<BackupExportReq>,
) -> Result<Response, ApiError> {
    let payload = s
        .build_full_backup(&req.include)
        .map_err(ApiError::internal)?;
    if req.passphrase.trim().is_empty() {
        if !req.allow_plaintext {
            return Err(ApiError::bad_request(
                "请提供至少 8 位加密口令，或显式确认明文导出",
            ));
        }
        let body = serde_json::to_vec(&payload).map_err(|e| ApiError::internal(e.to_string()))?;
        let mut resp = Response::new(axum::body::Body::from(body));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static(r#"attachment; filename="prismray-backup-v4.json""#),
        );
        return Ok(resp);
    }
    let plain_json = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
    );
    let env = encrypt_backup_payload(plain_json, Zeroizing::new(req.passphrase)).await?;
    let body = serde_json::to_vec(&env).map_err(|e| ApiError::internal(e.to_string()))?;
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"attachment; filename="prismray-backup-v5.enc.json""#),
    );
    Ok(resp)
}

#[derive(Deserialize, Default)]
pub struct BackupPostQuery {
    #[serde(default)]
    mode: String,
}

fn has_non_null_section(top: &serde_json::Map<String, Value>, key: &str) -> bool {
    top.get(key).map(|v| !v.is_null()).unwrap_or(false)
}

fn is_zero_routing_profile(rp: &RoutingProfile) -> bool {
    rp.mode.trim().is_empty()
        && !rp.bypass_lan
        && !rp.bypass_cn
        && !rp.block_ads
        && !rp.fake_ip
        && rp.hijack_dns.is_none()
        && rp.kill_switch.is_none()
        && rp.local_dns.trim().is_empty()
        && rp.remote_dns.trim().is_empty()
        && rp.log_level.trim().is_empty()
        && rp.custom_rules.is_empty()
        && rp.fake_ip_filter.is_empty()
        && rp.per_app_mode.trim().is_empty()
        && rp.per_app_packages.is_empty()
        && !rp.allow_lan_broadcast
}

pub async fn handle_post_backup(
    State(s): State<Arc<ApiServer>>,
    Query(q): Query<BackupPostQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    if q.mode.trim().eq_ignore_ascii_case("merge") {
        return handle_merge_backup(s, headers, body).await;
    }
    let header_pass = headers
        .get("x-backup-passphrase")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (plain_raw, was_encrypted) = unwrap_backup_payload(&body, header_pass).await?;

    let _op = s.op_mu.lock().await;
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "请先断开连接再恢复备份",
        ));
    }

    let top: serde_json::Map<String, Value> =
        serde_json::from_slice(&plain_raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let mut b: FullBackup =
        serde_json::from_slice(&plain_raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    validate_full_backup(&mut b)?;

    let prev_nodes = s.store.list_nodes();
    let prev_listeners = s.store.list_listeners();
    let prev_groups = s.store.list_groups().unwrap_or_default();
    let prev_subs = s.store.list_subscriptions().unwrap_or_default();
    let rollback = s.capture_backup_rollback();

    let has_nodes = has_non_null_section(&top, "nodes");
    let has_listeners = has_non_null_section(&top, "listeners");
    let has_groups = has_non_null_section(&top, "groups");
    let check_nodes = if has_nodes { &b.nodes } else { &prev_nodes };
    let check_groups = if has_groups { &b.groups } else { &prev_groups };
    if has_nodes || has_groups {
        validate_all_detours(check_nodes, check_groups).map_err(ApiError::bad_request)?;
    }
    if has_listeners {
        let cfg_snap = s.config_snapshot();
        validate_backup_listener_ports(&b.listeners, cfg_snap.as_ref())?;
    }
    if has_nodes || has_listeners {
        let restore_nodes = if has_nodes { &b.nodes } else { &prev_nodes };
        let restore_listeners = if has_listeners {
            &b.listeners
        } else {
            &prev_listeners
        };
        if let Err(e) = s.store.restore(restore_nodes, restore_listeners) {
            return Err(ApiError::bad_request(e.to_string()));
        }
        if has_nodes && !has_non_null_section(&top, "groups") && !prev_groups.is_empty() {
            let valid_node_ids: HashSet<&str> = restore_nodes
                .iter()
                .filter(|n| !n.id.is_empty())
                .map(|n| n.id.as_str())
                .collect();
            let valid_group_ids: HashSet<String> = prev_groups
                .iter()
                .filter(|g| !g.id.is_empty())
                .map(|g| g.id.clone())
                .collect();
            let mut preserved = Vec::with_capacity(prev_groups.len());
            for mut g in prev_groups {
                g.node_ids
                    .retain(|mid| valid_node_ids.contains(mid.as_str()));
                if !g.selected_node_id.is_empty()
                    && !valid_node_ids.contains(g.selected_node_id.as_str())
                {
                    g.selected_node_id.clear();
                    g.manual_pin = false;
                }
                if !g.detour_id.is_empty()
                    && !valid_node_ids.contains(g.detour_id.as_str())
                    && !valid_group_ids.contains(&g.detour_id)
                {
                    g.detour_id.clear();
                }
                preserved.push(g);
            }
            if let Err(e) = s.store.replace_groups(&preserved) {
                s.apply_backup_rollback(rollback);
                return Err(ApiError::internal(e.to_string()));
            }
        }
    }

    if has_non_null_section(&top, "groups") {
        if let Err(e) = s.store.replace_groups(&b.groups) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::bad_request(e.to_string()));
        }
    }

    if has_non_null_section(&top, "subscriptions") {
        let incoming_ids: HashSet<&str> = b.subscriptions.iter().map(|s| s.id.as_str()).collect();
        for old_sub in &prev_subs {
            if !incoming_ids.contains(old_sub.id.as_str()) {
                if let Err(e) = s.store.delete_subscription(&old_sub.id) {
                    s.apply_backup_rollback(rollback);
                    return Err(ApiError::internal(e.to_string()));
                }
            }
        }
        for sub in &b.subscriptions {
            if let Err(e) = s.store.save_subscription(sub) {
                s.apply_backup_rollback(rollback);
                return Err(ApiError::bad_request(e.to_string()));
            }
        }
    }

    if b.version >= 4 {
        if has_non_null_section(&top, "routing_profiles") && !b.routing_profiles.is_empty() {
            let mut metas = Vec::new();
            let mut meta_ids = HashSet::new();
            for np in &b.routing_profiles {
                let pid = np.meta.id.trim();
                if pid.is_empty() || np.meta.name.trim().is_empty() {
                    continue;
                }
                if let Err(e) = s.save_routing_profile_by_id(pid, np.profile.clone()) {
                    s.apply_backup_rollback(rollback);
                    return Err(ApiError::internal(e));
                }
                metas.push(np.meta.clone());
                meta_ids.insert(pid.to_string());
            }
            if !metas.is_empty() {
                if let Err(e) = s.save_profile_metas(&metas) {
                    s.apply_backup_rollback(rollback);
                    return Err(ApiError::internal(e));
                }
                let mut act = b.active_profile_id.trim().to_string();
                if act.is_empty() || !meta_ids.contains(&act) {
                    act = metas[0].id.clone();
                }
                s.set_active_routing_profile_id(&act);
                if let Err(e) = s.store.put_setting(ACTIVE_PROFILE_SETTING_KEY, &act) {
                    s.apply_backup_rollback(rollback);
                    return Err(ApiError::internal(e.to_string()));
                }
            }
        }
        if has_non_null_section(&top, "routing_profile") {
            if let Some(ref rp) = b.routing_profile {
                if !is_zero_routing_profile(rp) {
                    if let Err(e) = s.save_routing_profile(rp.clone()) {
                        s.apply_backup_rollback(rollback);
                        return Err(ApiError::internal(e));
                    }
                }
            }
        }
        s.invalidate_routing_profile_cache();
        if has_non_null_section(&top, "rule_sets") {
            let rs_dir = s.rule_set_dir();
            let incoming_rs_ids: HashSet<&str> = b
                .rule_sets
                .iter()
                .map(|rs| rs.id.trim())
                .filter(|id| is_safe_ruleset_ident(id))
                .collect();
            if let Ok(existing_rs) = s.store.list_rule_sets() {
                for old_rs in existing_rs {
                    if !incoming_rs_ids.contains(old_rs.id.as_str()) {
                        if let Err(e) = s.store.delete_rule_set(&old_rs.id) {
                            s.apply_backup_rollback(rollback);
                            return Err(ApiError::internal(e.to_string()));
                        }
                    }
                }
            }
            for rs in &b.rule_sets {
                let id = rs.id.trim();
                let tag = rs.tag.trim();
                if !is_safe_ruleset_ident(id) || !is_safe_ruleset_ident(tag) {
                    continue;
                }
                let clean_path = sanitize_ruleset_path(&rs_dir, tag, &rs.local_path)
                    .or_else(|_| sanitize_ruleset_path(&rs_dir, tag, ""));
                let Ok(clean_path) = clean_path else {
                    continue;
                };
                let source_type = if rs.source_type.trim().is_empty() {
                    "remote"
                } else {
                    rs.source_type.trim()
                };
                if !matches!(source_type, "remote" | "local" | "inline") {
                    continue;
                }
                let mut clean_url = String::new();
                if source_type == "remote" {
                    let Ok(valid_u) = validate_ruleset_url(&rs.url) else {
                        continue;
                    };
                    clean_url = valid_u;
                }
                let saved_path = if source_type == "inline" {
                    String::new()
                } else {
                    clean_path
                };
                if let Err(e) = s.store.save_rule_set(RuleSetRecord {
                    id: id.to_string(),
                    tag: tag.to_string(),
                    format: rs.format.clone(),
                    source_type: source_type.to_string(),
                    url: clean_url,
                    local_path: saved_path,
                    update_interval: rs.update_interval.clone(),
                    enabled: rs.enabled,
                    last_synced_at: rs.last_synced_at.clone(),
                    size_bytes: rs.size_bytes,
                }) {
                    s.apply_backup_rollback(rollback);
                    return Err(ApiError::internal(e.to_string()));
                }
            }
        }
    }

    if let Some(ref prefs) = b.preferences {
        if let Err(e) = s.store.put_setting("app.preferences", prefs) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::internal(e.to_string()));
        }
        if b.version == 3 {
            let synced = sync_routing_from_preferences(RoutingProfile::default_profile(), prefs);
            if let Err(e) = s.save_routing_profile(synced) {
                s.apply_backup_rollback(rollback);
                return Err(ApiError::internal(e));
            }
        }
    }
    if let Some(ref health) = b.health {
        if let Err(e) = s.store.put_setting("health.settings", health) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::internal(e.to_string()));
        }
    }

    Ok(Json(json!({
        "version": b.version,
        "encrypted": was_encrypted,
        "nodes": b.nodes.len(),
        "listeners": b.listeners.len(),
        "groups": b.groups.len(),
        "subscriptions": b.subscriptions.len(),
        "restart_required": false,
    }))
    .into_response())
}

fn decode_merge_payload(raw: &[u8]) -> Result<(FullBackup, Option<Value>), ApiError> {
    let mut b: FullBackup =
        serde_json::from_slice(raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if b.version == 0 {
        b.version = 4;
    }
    let top: serde_json::Map<String, Value> =
        serde_json::from_slice(raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if let Some(rp) = top.get("routing_profile") {
        if !rp.is_null() {
            return Ok((b, Some(rp.clone())));
        }
    }
    for key in ["custom_rules", "local_dns", "remote_dns"] {
        if top.contains_key(key) {
            let standalone: RoutingProfile =
                serde_json::from_slice(raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
            b.routing_profile = Some(standalone);
            return Ok((b, Some(Value::Object(top))));
        }
    }
    Ok((b, None))
}

fn merge_routing_profile(
    existing: &RoutingProfile,
    routing_val: &Value,
) -> Result<RoutingProfile, ApiError> {
    let prev_rules = existing.custom_rules.clone();
    let mut base_val =
        serde_json::to_value(existing).map_err(|e| ApiError::internal(e.to_string()))?;
    if let (Value::Object(base_map), Value::Object(patch_map)) = (&mut base_val, routing_val) {
        base_map.insert("custom_rules".into(), Value::Array(Vec::new()));
        for (k, v) in patch_map {
            base_map.insert(k.clone(), v.clone());
        }
    }
    let mut merged: RoutingProfile =
        serde_json::from_value(base_val).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mut seen_ids = HashSet::new();
    let mut seen_sigs = HashSet::new();
    for r in &merged.custom_rules {
        if !r.id.trim().is_empty() {
            seen_ids.insert(r.id.trim().to_string());
        }
        if let Ok(sig) = serde_json::to_string(r) {
            seen_sigs.insert(sig);
        }
    }
    for old in prev_rules {
        if !old.id.trim().is_empty() && seen_ids.contains(old.id.trim()) {
            continue;
        }
        if let Ok(sig) = serde_json::to_string(&old) {
            if seen_sigs.contains(&sig) {
                continue;
            }
        }
        merged.custom_rules.push(old);
    }
    merged.normalize();
    Ok(merged)
}

async fn handle_merge_backup(
    s: Arc<ApiServer>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let header_pass = headers
        .get("x-backup-passphrase")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (plain_raw, was_encrypted) = unwrap_backup_payload(&body, header_pass).await?;
    let (mut b, routing_raw) = decode_merge_payload(&plain_raw)?;

    let _op = s.op_mu.lock().await;
    validate_full_backup(&mut b)?;

    let mut known_nodes: HashSet<String> = s
        .store
        .list_nodes()
        .into_iter()
        .filter(|n| !n.id.is_empty())
        .map(|n| n.id)
        .collect();
    for n in &mut b.nodes {
        if n.id.trim().is_empty() {
            n.id = new_random_id("node-");
        }
        n.validate().map_err(ApiError::bad_request)?;
        known_nodes.insert(n.id.clone());
    }
    for l in &mut b.listeners {
        if l.id.trim().is_empty() {
            l.id = new_random_id("lis-");
        }
        if !(1..=65535).contains(&l.port)
            || l.address.is_empty()
            || !is_valid_bind_host(&l.address)
            || !matches!(l.protocol.as_str(), "http" | "socks" | "mixed")
        {
            return Err(ApiError::bad_request(format!(
                "invalid listener {:?}",
                l.id
            )));
        }
        if let Some(ref mut pol) = l.routing_policy {
            pol.normalize_and_validate()
                .map_err(ApiError::bad_request)?;
        }
        for nid in &l.node_ids {
            if !known_nodes.contains(nid) {
                return Err(ApiError::bad_request(format!(
                    "listener {:?} references missing node {:?}",
                    l.id, nid
                )));
            }
        }
    }
    if !b.listeners.is_empty() {
        let mut merged_listeners: HashMap<String, ListenConfig> = s
            .store
            .list_listeners()
            .into_iter()
            .map(|l| (l.id.clone(), l))
            .collect();
        for l in &b.listeners {
            merged_listeners.insert(l.id.clone(), l.clone());
        }
        let all_listeners: Vec<ListenConfig> = merged_listeners.into_values().collect();
        let cfg_snap = s.config_snapshot();
        validate_backup_listener_ports(&all_listeners, cfg_snap.as_ref())?;
    }
    for g in &b.groups {
        if g.id.trim().is_empty() || g.name.trim().is_empty() {
            return Err(ApiError::bad_request("group ID and name are required"));
        }
        if !matches!(
            canonical_group_strategy(&g.strategy).as_str(),
            "selector" | "urltest" | "failover" | "loadbalance"
        ) {
            return Err(ApiError::bad_request(format!(
                "invalid group strategy {:?}",
                g.strategy
            )));
        }
        for nid in &g.node_ids {
            if !known_nodes.contains(nid) {
                return Err(ApiError::bad_request(format!(
                    "group {:?} references missing node {:?}",
                    g.id, nid
                )));
            }
        }
    }
    {
        let mut merged_nodes: HashMap<String, Node> = s
            .store
            .list_nodes()
            .into_iter()
            .map(|n| (n.id.clone(), n))
            .collect();
        for n in &b.nodes {
            merged_nodes.insert(n.id.clone(), n.clone());
        }
        let mut merged_groups: HashMap<String, Group> = s
            .store
            .list_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.id.clone(), g))
            .collect();
        for g in &b.groups {
            merged_groups.insert(g.id.clone(), g.clone());
        }
        let all_nodes: Vec<Node> = merged_nodes.into_values().collect();
        let all_groups: Vec<Group> = merged_groups.into_values().collect();
        validate_all_detours(&all_nodes, &all_groups).map_err(ApiError::bad_request)?;
    }

    let rollback = s.capture_backup_rollback();
    for n in &b.nodes {
        let res = if s.store.get_node(&n.id).is_some() {
            s.store.update_node(n)
        } else {
            s.store.add_node(n)
        };
        if let Err(e) = res {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::internal(e.to_string()));
        }
    }
    let existing_listeners: HashSet<String> =
        s.store.list_listeners().into_iter().map(|l| l.id).collect();
    for l in &b.listeners {
        let res = if existing_listeners.contains(&l.id) {
            s.store.update_listener(l)
        } else {
            s.store.add_listener(l)
        };
        if let Err(e) = res {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::internal(e.to_string()));
        }
    }
    for g in &b.groups {
        if let Err(e) = s.store.save_group(g.clone()) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::bad_request(e.to_string()));
        }
    }
    for sub in &b.subscriptions {
        if let Err(e) = s.store.save_subscription(sub) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::bad_request(e.to_string()));
        }
    }
    let rs_dir = s.rule_set_dir();
    for rs in &b.rule_sets {
        let rs_id = rs.id.trim();
        let rs_tag = rs.tag.trim();
        if rs_id.is_empty()
            || rs_tag.is_empty()
            || rs_id.contains('/')
            || rs_id.contains('\\')
            || rs_id.contains("..")
            || rs_tag.contains('/')
            || rs_tag.contains('\\')
            || rs_tag.contains("..")
        {
            continue;
        }
        let source_type = if rs.source_type.trim().is_empty() {
            "remote"
        } else {
            rs.source_type.trim()
        };
        let (clean_url, clean_path) = match source_type {
            "remote" => {
                let u = match validate_ruleset_url(&rs.url) {
                    Ok(u) => u,
                    Err(e) => {
                        s.apply_backup_rollback(rollback);
                        return Err(ApiError::bad_request(format!(
                            "invalid ruleset URL in merge backup: {e}"
                        )));
                    }
                };
                let p = match sanitize_ruleset_path(&rs_dir, rs_tag, &rs.local_path) {
                    Ok(p) => p,
                    Err(e) => {
                        s.apply_backup_rollback(rollback);
                        return Err(ApiError::bad_request(format!(
                            "invalid ruleset local_path in merge backup: {e}"
                        )));
                    }
                };
                (u, p)
            }
            "local" => {
                let p = match sanitize_ruleset_path(&rs_dir, rs_tag, &rs.local_path) {
                    Ok(p) => p,
                    Err(e) => {
                        s.apply_backup_rollback(rollback);
                        return Err(ApiError::bad_request(format!(
                            "invalid ruleset local_path in merge backup: {e}"
                        )));
                    }
                };
                (String::new(), p)
            }
            "inline" => (String::new(), String::new()),
            _ => {
                s.apply_backup_rollback(rollback);
                return Err(ApiError::bad_request(
                    "invalid ruleset source_type in merge backup",
                ));
            }
        };
        let format = match rs.format.trim() {
            "source" => "source",
            _ => "binary",
        };
        let _ = s.store.save_rule_set(RuleSetRecord {
            id: rs_id.to_string(),
            tag: rs_tag.to_string(),
            format: format.to_string(),
            source_type: source_type.to_string(),
            url: clean_url,
            local_path: clean_path,
            update_interval: rs.update_interval.clone(),
            enabled: rs.enabled,
            last_synced_at: rs.last_synced_at.clone(),
            size_bytes: rs.size_bytes,
        });
    }

    let custom_count = if let Some(ref raw_rp) = routing_raw {
        let cur = s
            .routing_profile()
            .unwrap_or_else(|_| RoutingProfile::default_profile());
        let merged = match merge_routing_profile(&cur, raw_rp) {
            Ok(m) => m,
            Err(e) => {
                s.apply_backup_rollback(rollback);
                return Err(e);
            }
        };
        let count = merged.custom_rules.len();
        if let Err(e) = s.save_routing_profile(merged) {
            s.apply_backup_rollback(rollback);
            return Err(ApiError::internal(e));
        }
        count
    } else {
        s.routing_profile()
            .map(|p| p.custom_rules.len())
            .unwrap_or(0)
    };

    if let Some(ref prefs) = b.preferences {
        let _ = s.store.put_setting("app.preferences", prefs);
    }
    if let Some(ref health) = b.health {
        let _ = s.store.put_setting("health.settings", health);
    }

    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            s.apply_backup_rollback(rollback);
            return Err(err);
        }
    }

    Ok(Json(json!({
        "mode": "merge",
        "version": b.version,
        "encrypted": was_encrypted,
        "nodes": b.nodes.len(),
        "groups": b.groups.len(),
        "custom_rules": custom_count,
        "restart_required": false,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct LegacyRestoreReq {
    #[serde(default)]
    version: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    nodes: Vec<Node>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    listeners: Vec<ListenConfig>,
}

pub async fn handle_restore(
    State(s): State<Arc<ApiServer>>,
    Json(mut b): Json<LegacyRestoreReq>,
) -> Result<Json<Value>, ApiError> {
    if b.version != 1 && b.version != 4 {
        return Err(ApiError::bad_request("invalid backup format"));
    }
    let existing_groups = s.store.list_groups().unwrap_or_default();
    validate_all_detours(&b.nodes, &existing_groups).map_err(ApiError::bad_request)?;

    let mut seen_ports = HashSet::new();
    let live_cfg = s.config_snapshot();
    for lis in &mut b.listeners {
        lis.protocol = lis.protocol.trim().to_ascii_lowercase();
        if !matches!(lis.protocol.as_str(), "mixed" | "socks" | "http") {
            return Err(ApiError::bad_request(
                "listener protocol must be mixed, socks, or http",
            ));
        }
        if !(1..=65535).contains(&lis.port) {
            return Err(ApiError::bad_request("listener port must be 1..65535"));
        }
        lis.address = lis
            .address
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if lis.address.is_empty() {
            lis.address = if lis.allow_lan {
                "0.0.0.0".into()
            } else {
                "127.0.0.1".into()
            };
        } else if !is_valid_bind_host(&lis.address) {
            return Err(ApiError::bad_request(format!(
                "invalid listener address {:?}",
                lis.address
            )));
        }
        if lis.enabled {
            if !seen_ports.insert(lis.port) {
                return Err(ApiError::bad_request(format!(
                    "duplicate listener port {}",
                    lis.port
                )));
            }
            if let Some(ref lc) = live_cfg {
                if lis.port == lc.server.port as i32
                    || lis.port == lc.sing_box.mixed_port as i32
                    || lis.port == lc.sing_box.clash_api_port as i32
                    || lis.port == lc.xray.stats_port as i32
                    || (lc.sing_box.tproxy_port > 0 && lis.port == lc.sing_box.tproxy_port as i32)
                    || (lc.sing_box.dns_port > 0 && lis.port == lc.sing_box.dns_port as i32)
                {
                    return Err(ApiError::bad_request(format!(
                        "listener port {} conflicts with core port",
                        lis.port
                    )));
                }
            }
        }
        if let Some(ref mut pol) = lis.routing_policy {
            pol.normalize_and_validate()
                .map_err(ApiError::bad_request)?;
        }
    }

    let _op = s.op_mu.lock().await;
    if s.ensure_orchestrator().status().running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "请先断开连接再恢复备份",
        ));
    }
    s.store
        .restore(&b.nodes, &b.listeners)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !existing_groups.is_empty() {
        let valid_node_ids: HashSet<&str> = b
            .nodes
            .iter()
            .filter(|n| !n.id.is_empty())
            .map(|n| n.id.as_str())
            .collect();
        let valid_group_ids: HashSet<&str> = existing_groups
            .iter()
            .filter(|g| !g.id.is_empty())
            .map(|g| g.id.as_str())
            .collect();
        let mut cleaned = Vec::with_capacity(existing_groups.len());
        let mut changed = false;
        for mut g in existing_groups.clone() {
            let orig_len = g.node_ids.len();
            g.node_ids
                .retain(|mid| valid_node_ids.contains(mid.as_str()));
            if g.node_ids.len() != orig_len {
                changed = true;
            }
            if !g.selected_node_id.is_empty()
                && !valid_node_ids.contains(g.selected_node_id.as_str())
            {
                g.selected_node_id.clear();
                g.manual_pin = false;
                changed = true;
            }
            if !g.detour_id.is_empty()
                && !valid_node_ids.contains(g.detour_id.as_str())
                && !valid_group_ids.contains(g.detour_id.as_str())
            {
                g.detour_id.clear();
                changed = true;
            }
            cleaned.push(g);
        }
        if changed {
            let _ = s.store.replace_groups(&cleaned);
        }
    }
    Ok(Json(json!({"restored": b.nodes.len()})))
}

pub fn recover_backup(cfg: &AppConfig) -> Result<(), String> {
    let dir = cfg.data_dir();
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let marker = dir.join("prismray.db.bak");
    if marker.exists() {
        let _ = std::fs::remove_file(&marker);
    }
    Ok(())
}
