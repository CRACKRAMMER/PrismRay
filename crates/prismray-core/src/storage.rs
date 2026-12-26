// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{parse_subscription_resilient, ListenConfig, Node};
use crate::crypto::{open_document, seal_document, CryptoError};
use crate::deserialize_null_default;
use crate::fileutil;

pub const DEFAULT_DB_PATH: &str = "prismray.db";
pub const SCHEMA_VERSION: i64 = 100;
pub const DEFAULT_LOAD_BALANCE_SHARDS: i32 = 4;
pub const MAX_LOAD_BALANCE_SHARDS_LIMIT: i32 = 36;
pub const MAX_LOAD_BALANCE_NODES_LIMIT: i32 = 256;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found")]
    NotFound,
    #[error("configuration is locked")]
    Locked,
    #[error("{0}")]
    Invalid(String),
}

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Group {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub strategy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selected_node_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub manual_pin: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub filter: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub tolerance_ms: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interval: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub priority_rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_failover: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failover_trigger: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub high_latency_ms: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub load_balance_shards: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub load_balance_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detour_id: String,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionRecord {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub include_regex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exclude_regex: String,
    #[serde(default)]
    pub upload_bytes: i64,
    #[serde(default)]
    pub download_bytes: i64,
    #[serde(default)]
    pub total_bytes: i64,
    #[serde(default)]
    pub expire_unix: i64,
    #[serde(default)]
    pub auto_update_hours: i32,
    #[serde(default)]
    pub imported_count: i32,
    #[serde(default)]
    pub skipped_count: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub last_updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficBucket {
    pub bucket_unix: i64,
    pub granularity: String,
    pub proxy_up: i64,
    pub proxy_down: i64,
    pub direct_up: i64,
    pub direct_down: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSetRecord {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub source_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub update_interval: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_synced_at: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingProfileRecord {
    pub id: String,
    pub document: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct SalvageResult {
    pub recovered_nodes: usize,
    pub deleted_nodes: usize,
    pub deleted_inbounds: usize,
    pub reset_sub_urls: usize,
    pub backup_path: String,
}

#[derive(Debug, Clone)]
pub struct NodeProbeMetricUpdate {
    pub id: String,
    pub latency_ms: Option<i32>,
    pub ping_ms: Option<i32>,
    pub down_mbps: Option<f64>,
    pub up_mbps: Option<f64>,
}

struct InnerStore {
    conn: Connection,
    key: Option<Zeroizing<[u8; 32]>>,
    encryption_required: bool,
}

const VAULT_SENTINEL_KEY: &str = "security.vault_sentinel";
const VAULT_SENTINEL_PAYLOAD: &[u8] = b"prismray-vault-v1";

pub struct Store {
    db_path: PathBuf,
    inner: Mutex<InnerStore>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let mut db_path = if path.as_os_str().is_empty() {
            PathBuf::from(DEFAULT_DB_PATH)
        } else {
            path.to_path_buf()
        };
        if db_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| !e.eq_ignore_ascii_case("db"))
            .unwrap_or(true)
        {
            db_path = db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(DEFAULT_DB_PATH);
        }
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fileutil::ensure_private_dir(parent)?;
        }
        // Pre-create the SQLite file with 0600 permissions so there is no world-readable window.
        if !db_path.exists() {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let _ = opts.open(&db_path);
        }
        let conn = Connection::open(&db_path)?;
        initialize_schema(&conn)?;
        let _ = fileutil::chmod_private(&db_path);
        let mut wal_path = db_path.as_os_str().to_os_string();
        wal_path.push("-wal");
        let _ = fileutil::chmod_private(Path::new(&wal_path));
        let mut shm_path = db_path.as_os_str().to_os_string();
        shm_path.push("-shm");
        let _ = fileutil::chmod_private(Path::new(&shm_path));
        let encryption_required = detect_existing_encryption(&conn);
        Ok(Self {
            db_path,
            inner: Mutex::new(InnerStore {
                conn,
                key: None,
                encryption_required,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.db_path
    }

    pub fn unlock(&self, key: &[u8]) -> Result<(), StorageError> {
        if key.len() != 32 {
            return Err(StorageError::Invalid("invalid data key".into()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(key);
        let candidate = Zeroizing::new(arr);

        let mut guard = self.inner.lock().unwrap();
        let sentinel_row: Option<Vec<u8>> = guard
            .conn
            .query_row(
                "SELECT document FROM settings WHERE key=?1",
                params![VAULT_SENTINEL_KEY],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ref sentinel_bytes) = sentinel_row {
            let (plain, encrypted) = open_document(
                Some(&candidate[..]),
                sentinel_bytes,
                &format!("setting:{VAULT_SENTINEL_KEY}"),
            )?;
            if !encrypted || plain.as_slice() != VAULT_SENTINEL_PAYLOAD {
                return Err(StorageError::Crypto(CryptoError::Aead));
            }
        }
        let mut plain: Vec<(String, String, Vec<u8>)> = Vec::new();
        {
            let mut stmt = guard.conn.prepare(
                "SELECT 'node', id, sealed_credentials FROM nodes
                 UNION ALL
                 SELECT 'inbound', id, document FROM inbounds
                 UNION ALL
                 SELECT 'sub', id, url_sealed FROM subscriptions",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let id: String = row.get(1)?;
                let body: Vec<u8> = row.get(2)?;
                let purpose = format!("{kind}:{id}");
                let (_, encrypted) = open_document(Some(&candidate[..]), &body, &purpose)?;
                if !encrypted {
                    plain.push((kind, id, body));
                }
            }
        }
        if !plain.is_empty() || sentinel_row.is_none() {
            let tx = guard.conn.transaction()?;
            for (kind, id, body) in plain {
                let sealed = seal_document(&candidate[..], &body, &format!("{kind}:{id}"))?;
                match kind.as_str() {
                    "node" => {
                        tx.execute(
                            "UPDATE nodes SET sealed_credentials=?1 WHERE id=?2",
                            params![sealed, id],
                        )?;
                    }
                    "inbound" => {
                        tx.execute(
                            "UPDATE inbounds SET document=?1 WHERE id=?2",
                            params![sealed, id],
                        )?;
                    }
                    "sub" => {
                        tx.execute(
                            "UPDATE subscriptions SET url_sealed=?1 WHERE id=?2",
                            params![sealed, id],
                        )?;
                    }
                    other => {
                        return Err(StorageError::Invalid(format!(
                            "unexpected sealed item kind {other:?}"
                        )));
                    }
                }
            }
            if sentinel_row.is_none() {
                let sealed_sentinel = seal_document(
                    &candidate[..],
                    VAULT_SENTINEL_PAYLOAD,
                    &format!("setting:{VAULT_SENTINEL_KEY}"),
                )?;
                tx.execute(
                    "INSERT INTO settings(key, document) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document, updated_at=CURRENT_TIMESTAMP",
                    params![VAULT_SENTINEL_KEY, sealed_sentinel],
                )?;
            }
            tx.commit()?;
            let _ = guard.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        guard.key = Some(candidate);
        guard.encryption_required = true;
        Ok(())
    }

    pub fn lock(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.key = None;
    }

    pub fn unlocked(&self) -> bool {
        let guard = self.inner.lock().unwrap();
        guard.key.is_some()
    }

    pub fn salvage_with_singbox_config(
        &self,
        key: &[u8],
        singbox_config_path: Option<&Path>,
    ) -> Result<SalvageResult, StorageError> {
        if key.len() != 32 {
            return Err(StorageError::Invalid("invalid data key".into()));
        }
        let mut guard = self.inner.lock().unwrap();
        let mut res = SalvageResult::default();
        let _ = guard.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        if let Ok(raw_db) = std::fs::read(&self.db_path) {
            let ts = chrono::Utc::now().timestamp();
            let bak = PathBuf::from(format!("{}.bak.{ts}", self.db_path.display()));
            if fileutil::write_private(&bak, &raw_db).is_ok() {
                res.backup_path = bak.to_string_lossy().into_owned();
            }
        }

        let mut recovered_by_id: HashMap<String, Node> = HashMap::new();
        if let Some(cfg_path) = singbox_config_path {
            if let Ok(raw_cfg) = std::fs::read_to_string(cfg_path) {
                if let Ok(parsed) = parse_subscription_resilient(&raw_cfg) {
                    for n in parsed.nodes {
                        if !n.name.is_empty() {
                            if let Some(trimmed) = n.name.strip_prefix("node-") {
                                if !trimmed.is_empty() {
                                    recovered_by_id.insert(trimmed.to_string(), n.clone());
                                }
                            }
                            recovered_by_id.insert(n.name.clone(), n);
                        }
                    }
                }
            }
        }

        struct NodeRow {
            id: String,
            sub_id: String,
            name: String,
            user_alias: String,
            favorite: i32,
            engine_pref: String,
            insecure_tls: i32,
            latency_ms: i32,
            body: Vec<u8>,
        }
        let mut node_rows = Vec::new();
        {
            let mut stmt = guard.conn.prepare(
                "SELECT id, sub_id, name, user_alias, favorite, engine_pref, insecure_tls, latency_ms, sealed_credentials FROM nodes",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                node_rows.push(NodeRow {
                    id: r.get(0)?,
                    sub_id: r.get(1)?,
                    name: r.get(2)?,
                    user_alias: r.get(3)?,
                    favorite: r.get(4)?,
                    engine_pref: r.get(5)?,
                    insecure_tls: r.get(6)?,
                    latency_ms: r.get(7)?,
                    body: r.get(8)?,
                });
            }
        }
        let mut inbound_rows: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut stmt = guard.conn.prepare("SELECT id, document FROM inbounds")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                inbound_rows.push((r.get(0)?, r.get(1)?));
            }
        }
        let mut sub_rows: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut stmt = guard
                .conn
                .prepare("SELECT id, url_sealed FROM subscriptions")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                sub_rows.push((r.get(0)?, r.get(1)?));
            }
        }

        let tx = guard.conn.transaction()?;
        for r in node_rows {
            if open_document(Some(key), &r.body, &format!("node:{}", r.id)).is_ok() {
                continue;
            }
            if let Some(src) = recovered_by_id.get(&r.id) {
                let mut rebuilt = src.clone();
                rebuilt.id = r.id.clone();
                rebuilt.sub_id = r.sub_id;
                if !r.name.is_empty() {
                    rebuilt.name = r.name;
                }
                rebuilt.user_alias = r.user_alias;
                rebuilt.favorite = r.favorite != 0;
                if !r.engine_pref.is_empty() {
                    rebuilt.engine_pref = r.engine_pref;
                }
                if r.latency_ms != 0 {
                    rebuilt.latency = r.latency_ms;
                }
                if r.insecure_tls != 0 {
                    rebuilt.allow_insecure = true;
                }
                let raw_json = serde_json::to_vec(&rebuilt)?;
                let sealed = seal_document(key, &raw_json, &format!("node:{}", r.id))?;
                tx.execute(
                    "UPDATE nodes SET sealed_credentials=?1 WHERE id=?2",
                    params![sealed, r.id],
                )?;
                res.recovered_nodes += 1;
            } else {
                tx.execute("DELETE FROM nodes WHERE id=?1", params![r.id])?;
                res.deleted_nodes += 1;
            }
        }
        for (id, body) in inbound_rows {
            if open_document(Some(key), &body, &format!("inbound:{id}")).is_ok() {
                continue;
            }
            tx.execute("DELETE FROM inbounds WHERE id=?1", params![id])?;
            res.deleted_inbounds += 1;
        }
        for (id, body) in sub_rows {
            if open_document(Some(key), &body, &format!("sub:{id}")).is_ok() {
                continue;
            }
            let empty_url = seal_document(key, b"", &format!("sub:{id}"))?;
            tx.execute(
                "UPDATE subscriptions SET url_sealed=?1 WHERE id=?2",
                params![empty_url, id],
            )?;
            res.reset_sub_urls += 1;
        }
        let sealed_sentinel = seal_document(
            key,
            VAULT_SENTINEL_PAYLOAD,
            &format!("setting:{VAULT_SENTINEL_KEY}"),
        )?;
        tx.execute(
            "INSERT INTO settings(key, document) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document, updated_at=CURRENT_TIMESTAMP",
            params![VAULT_SENTINEL_KEY, sealed_sentinel],
        )?;
        tx.commit()?;
        let _ = guard.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(res)
    }

    pub fn count_nodes(&self) -> Result<usize, StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let n: i64 = guard
            .conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?;
        Ok(n.max(0) as usize)
    }

    pub fn list_nodes(&self) -> Vec<Node> {
        self.try_list_nodes().unwrap_or_default()
    }

    pub(crate) fn try_list_nodes(&self) -> Result<Vec<Node>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard.conn.prepare(
            "SELECT id, sub_id, user_alias, favorite, engine_pref, latency_ms, sealed_credentials FROM nodes ORDER BY favorite DESC, rowid ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(decode_node_row(guard.key.as_deref().map(|k| &k[..]), row)?);
        }
        Ok(out)
    }

    // All API clients write through this store's single connection. The
    // counter also covers writers that do not acquire the runtime operation lock.
    pub(crate) fn change_counter(&self) -> u64 {
        self.inner.lock().unwrap().conn.total_changes()
    }

    pub(crate) fn delete_verified_duplicates(
        &self,
        ids: &std::collections::HashSet<&str>,
        revision: u64,
    ) -> Result<bool, StorageError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        if guard.conn.total_changes() != revision {
            return Ok(false);
        }
        let tx = guard.conn.transaction()?;
        for id in ids {
            if tx.execute("DELETE FROM nodes WHERE id=?1", params![id])? != 1 {
                return Ok(false);
            }
            tx.execute(
                "UPDATE groups SET selected_node_id='', manual_pin=0 WHERE selected_node_id=?1",
                params![id],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn list_nodes_by_subscription(&self, sub_id: &str) -> Vec<Node> {
        let guard = self.inner.lock().unwrap();
        let Ok(mut stmt) = guard.conn.prepare(
            "SELECT id, sub_id, user_alias, favorite, engine_pref, latency_ms, sealed_credentials FROM nodes WHERE sub_id=?1 ORDER BY rowid ASC",
        ) else {
            return vec![];
        };
        let Ok(mut rows) = stmt.query(params![sub_id]) else {
            return vec![];
        };
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next() {
            if let Ok(node) = decode_node_row(guard.key.as_deref().map(|k| &k[..]), r) {
                out.push(node);
            } else {
                return vec![];
            }
        }
        out
    }

    pub fn get_node(&self, id: &str) -> Option<Node> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard
            .conn
            .prepare("SELECT id, sub_id, user_alias, favorite, engine_pref, latency_ms, sealed_credentials FROM nodes WHERE id=?1")
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let r = rows.next().ok()??;
        decode_node_row(guard.key.as_deref().map(|k| &k[..]), r).ok()
    }

    pub fn add_node(&self, node: &Node) -> Result<(), StorageError> {
        self.add_multiple(std::slice::from_ref(node))
    }

    pub fn add_multiple(&self, nodes: &[Node]) -> Result<(), StorageError> {
        let mut guard = self.inner.lock().unwrap();
        let req_enc = guard.encryption_required;
        let key_copy = guard.key.clone();
        let key_slice = key_copy.as_deref().map(|k| &k[..]);
        let tx = guard.conn.transaction()?;
        for n in nodes {
            if n.id.is_empty() {
                return Err(StorageError::Invalid("invalid node".into()));
            }
            upsert_node_tx(&tx, key_slice, req_enc, true, n)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn update_node(&self, node: &Node) -> Result<(), StorageError> {
        if node.id.is_empty() {
            return Err(StorageError::Invalid("invalid node".into()));
        }
        let guard = self.inner.lock().unwrap();
        let body = encode_node(
            guard.key.as_deref().map(|k| &k[..]),
            guard.encryption_required,
            node,
        )?;
        let affected = guard.conn.execute(
            "UPDATE nodes SET sub_id=?1, name=?2, user_alias=?3, favorite=?4, protocol=?5, engine_pref=?6, address=?7, port=?8, insecure_tls=?9, latency_ms=?10, sealed_credentials=?11, updated_at=CURRENT_TIMESTAMP WHERE id=?12",
            params![
                node.sub_id,
                node.name,
                node.user_alias,
                bool_int(node.favorite),
                node.protocol.as_str(),
                engine_pref_or_default(&node.engine_pref),
                node.address,
                node.port,
                bool_int(node.allow_insecure),
                node.latency,
                body,
                node.id
            ],
        )?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn delete_node(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let key_slice = guard.key.as_deref().map(|k| &k[..]);
        {
            let mut stmt = guard
                .conn
                .prepare("SELECT id, document FROM inbounds ORDER BY rowid ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let lid: String = r.get(0)?;
                let body: Vec<u8> = r.get(1)?;
                let (plain, _) = open_document(key_slice, &body, &format!("inbound:{lid}"))?;
                if let Ok(inbound) = serde_json::from_slice::<ListenConfig>(&plain) {
                    if inbound.node_ids.iter().any(|nid| nid == id) {
                        return Err(StorageError::Invalid(format!(
                            "node is referenced by inbound {:?}",
                            inbound.name
                        )));
                    }
                }
            }
        }
        let affected = guard
            .conn
            .execute("DELETE FROM nodes WHERE id=?1", params![id])?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        let _ = guard.conn.execute(
            "UPDATE groups SET selected_node_id='', manual_pin=0 WHERE selected_node_id=?1",
            params![id],
        );
        Ok(())
    }

    pub fn update_latency(&self, id: &str, latency: i32) -> Result<(), StorageError> {
        self.update_nodes_probe_metrics_batch(&[NodeProbeMetricUpdate {
            id: id.to_string(),
            latency_ms: Some(latency),
            ping_ms: None,
            down_mbps: None,
            up_mbps: None,
        }])
    }

    pub fn update_nodes_probe_metrics_batch(
        &self,
        updates: &[NodeProbeMetricUpdate],
    ) -> Result<(), StorageError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut guard = self.inner.lock().unwrap();
        let req_enc = guard.encryption_required;
        let key_copy = guard.key.clone();
        let key_slice = key_copy.as_deref().map(|k| &k[..]);
        let tx = guard.conn.transaction()?;
        let mut not_found = false;
        for u in updates {
            let row: Option<(i32, Vec<u8>)> = tx
                .query_row(
                    "SELECT latency_ms, sealed_credentials FROM nodes WHERE id=?1",
                    params![u.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((mut cur_lat, body)) = row else {
                if updates.len() == 1 {
                    not_found = true;
                }
                continue;
            };
            let (plain, _) = open_document(key_slice, &body, &format!("node:{}", u.id))?;
            let mut n: Node = serde_json::from_slice(&plain)?;
            if let Some(lat) = u.latency_ms {
                n.latency = lat;
                cur_lat = lat;
            }
            if let Some(ping) = u.ping_ms {
                n.ping_ms = ping;
            }
            if let Some(down) = u.down_mbps {
                n.down_speed_mbps = down;
            }
            if let Some(up) = u.up_mbps {
                n.up_speed_mbps = up;
            }
            let updated_body = encode_node(key_slice, req_enc, &n)?;
            tx.execute(
                "UPDATE nodes SET latency_ms=?1, sealed_credentials=?2 WHERE id=?3",
                params![cur_lat, updated_body, u.id],
            )?;
        }
        if not_found {
            return Err(StorageError::NotFound);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn sync_subscription_nodes(
        &self,
        sub_id: &str,
        nodes: &[Node],
    ) -> Result<(), StorageError> {
        self.sync_nodes(sub_id, &format!("{sub_id}-"), nodes)
    }

    pub fn sync_nodes(
        &self,
        sub_id: &str,
        id_prefix: &str,
        nodes: &[Node],
    ) -> Result<(), StorageError> {
        for n in nodes {
            if n.id.is_empty() {
                return Err(StorageError::Invalid("invalid node".into()));
            }
            n.validate().map_err(StorageError::Invalid)?;
        }
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let req_enc = guard.encryption_required;
        let key_copy = guard.key.clone();
        let key_slice = key_copy.as_deref().map(|k| &k[..]);
        let tx = guard.conn.transaction()?;

        let mut referenced = HashSet::new();
        {
            let mut stmt = tx.prepare("SELECT id, document FROM inbounds ORDER BY rowid ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let lid: String = r.get(0)?;
                let body: Vec<u8> = r.get(1)?;
                let (plain, _) = open_document(key_slice, &body, &format!("inbound:{lid}"))?;
                if let Ok(inbound) = serde_json::from_slice::<ListenConfig>(&plain) {
                    for nid in inbound.node_ids {
                        referenced.insert(nid);
                    }
                }
            }
        }

        let mut incoming_ids = HashSet::with_capacity(nodes.len());
        let mut incoming_nodes: Vec<Node> = nodes.to_vec();
        for n in &mut incoming_nodes {
            incoming_ids.insert(n.id.clone());
            if n.sub_id.is_empty() && !sub_id.is_empty() {
                n.sub_id = sub_id.to_string();
            }
        }

        // Only match legacy empty-sub_id rows by id_prefix when the prefix belongs to a concrete
        // subscription ID (never bare "sub-" or manual "node-" prefixes).
        let allow_legacy_prefix = !id_prefix.is_empty()
            && id_prefix.starts_with("sub-")
            && id_prefix.len() > "sub-".len();

        let mut existing: HashMap<String, Node> = HashMap::new();
        {
            let mut stmt = if allow_legacy_prefix {
                tx.prepare(
                    "SELECT id, sealed_credentials FROM nodes WHERE sub_id=?1 OR (sub_id='' AND id LIKE ?2 ESCAPE '\\')",
                )?
            } else {
                tx.prepare("SELECT id, sealed_credentials FROM nodes WHERE sub_id=?1")?
            };
            let escaped_prefix = escape_sql_like(id_prefix);
            let like_pat = format!("{escaped_prefix}%");
            let mut rows = if allow_legacy_prefix {
                stmt.query(params![sub_id, like_pat])?
            } else {
                stmt.query(params![sub_id])?
            };
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                let body: Vec<u8> = r.get(1)?;
                let prev = open_document(key_slice, &body, &format!("node:{id}"))
                    .ok()
                    .and_then(|(p, _)| serde_json::from_slice::<Node>(&p).ok())
                    .unwrap_or_else(|| Node {
                        id: id.clone(),
                        ..Default::default()
                    });
                existing.insert(id, prev);
            }
        }

        for id in existing.keys() {
            if incoming_ids.contains(id) || referenced.contains(id) {
                continue;
            }
            tx.execute("DELETE FROM nodes WHERE id=?1", params![id])?;
            tx.execute(
                "UPDATE groups SET selected_node_id='', manual_pin=0 WHERE selected_node_id=?1",
                params![id],
            )?;
        }
        for n in &mut incoming_nodes {
            if let Some(prev) = existing.get(&n.id) {
                if n.user_alias.is_empty() {
                    n.user_alias = prev.user_alias.clone();
                }
                if !n.favorite {
                    n.favorite = prev.favorite;
                }
                if n.detour_id.is_empty() {
                    n.detour_id = prev.detour_id.clone();
                }
                if n.engine_pref.is_empty() {
                    n.engine_pref = prev.engine_pref.clone();
                }
                if n.group.is_empty() {
                    n.group = prev.group.clone();
                }
                if n.tags.is_empty() && !prev.tags.is_empty() {
                    n.tags = prev.tags.clone();
                }
                if n.latency == 0 {
                    n.latency = prev.latency;
                }
                if n.ping_ms == 0 {
                    n.ping_ms = prev.ping_ms;
                }
                if n.down_speed_mbps == 0.0 {
                    n.down_speed_mbps = prev.down_speed_mbps;
                }
                if n.up_speed_mbps == 0.0 {
                    n.up_speed_mbps = prev.up_speed_mbps;
                }
            }
            upsert_node_tx(&tx, key_slice, req_enc, false, n)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_listeners(&self) -> Vec<ListenConfig> {
        self.try_list_listeners().unwrap_or_default()
    }

    pub(crate) fn try_list_listeners(&self) -> Result<Vec<ListenConfig>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard
            .conn
            .prepare("SELECT id, document FROM inbounds ORDER BY rowid ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let body: Vec<u8> = row.get(1)?;
            let (plain, _) = open_document(
                guard.key.as_deref().map(|k| &k[..]),
                &body,
                &format!("inbound:{id}"),
            )?;
            out.push(serde_json::from_slice(&plain)?);
        }
        Ok(out)
    }

    pub fn get_listener(&self, id: &str) -> Option<ListenConfig> {
        let guard = self.inner.lock().unwrap();
        let body: Vec<u8> = guard
            .conn
            .query_row(
                "SELECT document FROM inbounds WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .ok()?;
        let (plain, _) = open_document(
            guard.key.as_deref().map(|k| &k[..]),
            &body,
            &format!("inbound:{id}"),
        )
        .ok()?;
        serde_json::from_slice(&plain).ok()
    }

    pub fn add_listener(&self, l: &ListenConfig) -> Result<(), StorageError> {
        if l.id.is_empty() {
            return Err(StorageError::Invalid("invalid listener".into()));
        }
        let guard = self.inner.lock().unwrap();
        let body = encode_inbound(
            guard.key.as_deref().map(|k| &k[..]),
            guard.encryption_required,
            l,
        )?;
        guard.conn.execute(
            "INSERT INTO inbounds(id, document) VALUES(?1, ?2)",
            params![l.id, body],
        )?;
        Ok(())
    }

    pub fn update_listener(&self, l: &ListenConfig) -> Result<(), StorageError> {
        if l.id.is_empty() {
            return Err(StorageError::Invalid("invalid listener".into()));
        }
        let guard = self.inner.lock().unwrap();
        let body = encode_inbound(
            guard.key.as_deref().map(|k| &k[..]),
            guard.encryption_required,
            l,
        )?;
        let affected = guard.conn.execute(
            "UPDATE inbounds SET document=?1, updated_at=CURRENT_TIMESTAMP WHERE id=?2",
            params![body, l.id],
        )?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn delete_listener(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let affected = guard
            .conn
            .execute("DELETE FROM inbounds WHERE id=?1", params![id])?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn restore(&self, nodes: &[Node], listeners: &[ListenConfig]) -> Result<(), StorageError> {
        validate_restore(nodes, listeners)?;
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let req_enc = guard.encryption_required;
        let key_copy = guard.key.clone();
        let key_slice = key_copy.as_deref().map(|k| &k[..]);
        let tx = guard.conn.transaction()?;
        tx.execute("DELETE FROM inbounds", [])?;
        tx.execute("DELETE FROM nodes", [])?;
        for n in nodes {
            upsert_node_tx(&tx, key_slice, req_enc, true, n)?;
        }
        for l in listeners {
            let body = encode_inbound(key_slice, req_enc, l)?;
            tx.execute(
                "INSERT INTO inbounds(id, document) VALUES(?1, ?2)",
                params![l.id, body],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_setting<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let body: Option<Vec<u8>> = guard
            .conn
            .query_row(
                "SELECT document FROM settings WHERE key=?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        match body {
            None => Ok(None),
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        }
    }

    pub fn put_setting<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<(), StorageError> {
        let body = serde_json::to_vec(value)?;
        let guard = self.inner.lock().unwrap();
        guard.conn.execute(
            "INSERT INTO settings(key, document) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document, updated_at=CURRENT_TIMESTAMP",
            params![key, body],
        )?;
        Ok(())
    }

    pub fn put_secret(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        let Some(ref k) = guard.key else {
            return Err(StorageError::Locked);
        };
        let body = seal_document(&k[..], value, &format!("setting:{key}"))?;
        guard.conn.execute(
            "INSERT INTO settings(key, document) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET document=excluded.document, updated_at=CURRENT_TIMESTAMP",
            params![key, body],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let Some(ref k) = guard.key else {
            return Err(StorageError::Locked);
        };
        let body: Option<Vec<u8>> = guard
            .conn
            .query_row(
                "SELECT document FROM settings WHERE key=?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = body else {
            return Ok(None);
        };
        let (plain, _) = open_document(Some(&k[..]), &bytes, &format!("setting:{key}"))?;
        Ok(Some(Zeroizing::new(plain)))
    }

    pub fn delete_setting(&self, key: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        guard
            .conn
            .execute("DELETE FROM settings WHERE key=?1", params![key])?;
        Ok(())
    }

    pub fn list_groups(&self) -> Result<Vec<Group>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard.conn.prepare(
            "SELECT id, name, strategy, selected_node_id, manual_pin, filter, tolerance_ms, interval, priority_rule, auto_failover, failover_trigger, high_latency_ms, load_balance_shards, load_balance_mode, detour_id, sort_order FROM groups ORDER BY sort_order, name",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        let mut index_by_id = HashMap::new();
        while let Some(r) = rows.next()? {
            let manual_pin_raw: i32 = r.get(4)?;
            let auto_failover_raw: i32 = r.get(9)?;
            let failover_trigger_raw: String = r.get(10)?;
            let high_lat_raw: i32 = r.get(11)?;
            let lb_shards_raw: i32 = r.get(12)?;
            let lb_mode_raw: String = r.get(13)?;
            let g = Group {
                id: r.get(0)?,
                name: r.get(1)?,
                strategy: r.get(2)?,
                selected_node_id: r.get(3)?,
                manual_pin: manual_pin_raw != 0,
                filter: r.get(5)?,
                tolerance_ms: r.get(6)?,
                interval: r.get(7)?,
                priority_rule: r.get(8)?,
                auto_failover: decode_group_auto_failover(auto_failover_raw),
                failover_trigger: canonical_failover_trigger(&failover_trigger_raw).into(),
                high_latency_ms: normalize_group_high_latency_ms(high_lat_raw),
                load_balance_shards: normalize_group_load_balance_shards(lb_shards_raw),
                load_balance_mode: canonical_load_balance_mode(&lb_mode_raw).into(),
                detour_id: r.get(14)?,
                sort_order: r.get(15)?,
                node_ids: vec![],
            };
            index_by_id.insert(g.id.clone(), out.len());
            out.push(g);
        }
        drop(rows);
        drop(stmt);
        if out.is_empty() {
            return Ok(out);
        }
        let mut mstmt = guard.conn.prepare(
            "SELECT group_id, node_id FROM group_members ORDER BY group_id, sort_order, node_id",
        )?;
        let mut mrows = mstmt.query([])?;
        while let Some(r) = mrows.next()? {
            let gid: String = r.get(0)?;
            let nid: String = r.get(1)?;
            if let Some(&idx) = index_by_id.get(&gid) {
                out[idx].node_ids.push(nid);
            }
        }
        Ok(out)
    }

    pub fn save_group(&self, mut g: Group) -> Result<(), StorageError> {
        validate_group(&g)?;
        g.priority_rule = normalize_group_priority_rule(&g.priority_rule).into();
        g.failover_trigger = canonical_failover_trigger(&g.failover_trigger).into();
        g.high_latency_ms = normalize_group_high_latency_ms(g.high_latency_ms);
        g.load_balance_shards = normalize_group_load_balance_shards(g.load_balance_shards);
        g.load_balance_mode = canonical_load_balance_mode(&g.load_balance_mode).into();
        if g.tolerance_ms <= 0 {
            g.tolerance_ms = 50;
        }
        if g.interval.trim().is_empty() {
            g.interval = "5m".into();
        }
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let tx = guard.conn.transaction()?;
        tx.execute(
            "INSERT INTO groups(id, name, strategy, selected_node_id, manual_pin, filter, tolerance_ms, interval, priority_rule, auto_failover, failover_trigger, high_latency_ms, load_balance_shards, load_balance_mode, detour_id, sort_order)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, strategy=excluded.strategy, selected_node_id=excluded.selected_node_id,
               manual_pin=excluded.manual_pin, filter=excluded.filter, tolerance_ms=excluded.tolerance_ms,
               interval=excluded.interval, priority_rule=excluded.priority_rule, auto_failover=excluded.auto_failover,
               failover_trigger=excluded.failover_trigger, high_latency_ms=excluded.high_latency_ms,
               load_balance_shards=excluded.load_balance_shards, load_balance_mode=excluded.load_balance_mode,
               detour_id=excluded.detour_id, sort_order=excluded.sort_order",
            params![
                g.id,
                g.name.trim(),
                g.strategy,
                g.selected_node_id,
                bool_int(g.manual_pin),
                g.filter,
                g.tolerance_ms,
                g.interval,
                g.priority_rule,
                encode_group_auto_failover(g.auto_failover),
                g.failover_trigger,
                g.high_latency_ms,
                g.load_balance_shards,
                g.load_balance_mode,
                g.detour_id.trim(),
                g.sort_order
            ],
        )?;
        tx.execute("DELETE FROM group_members WHERE group_id=?1", params![g.id])?;
        for (i, nid) in g.node_ids.iter().enumerate() {
            tx.execute(
                "INSERT INTO group_members(group_id, node_id, sort_order) VALUES(?1,?2,?3)",
                params![g.id, nid, i as i32],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn reorder_groups(&self, ordered_ids: &[String]) -> Result<(), StorageError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let mut existing_order = Vec::new();
        let mut existing_set = HashSet::new();
        {
            let mut stmt = guard
                .conn
                .prepare("SELECT id FROM groups ORDER BY sort_order, name")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                existing_set.insert(id.clone());
                existing_order.push(id);
            }
        }
        let mut final_order = Vec::with_capacity(existing_order.len());
        let mut seen = HashSet::new();
        for raw in ordered_ids {
            let id = raw.trim();
            if id.is_empty() {
                continue;
            }
            if !existing_set.contains(id) {
                return Err(StorageError::Invalid(format!("unknown group id {id:?}")));
            }
            if seen.insert(id.to_string()) {
                final_order.push(id.to_string());
            }
        }
        for id in existing_order {
            if seen.insert(id.clone()) {
                final_order.push(id);
            }
        }
        let tx = guard.conn.transaction()?;
        for (idx, id) in final_order.iter().enumerate() {
            tx.execute(
                "UPDATE groups SET sort_order=?1 WHERE id=?2",
                params![(idx + 1) as i32, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_group_selection(
        &self,
        group_id: &str,
        node_id: &str,
        manual_pin: bool,
    ) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let clean = node_id.trim();
        let pin = bool_int(manual_pin && !clean.is_empty());
        let affected = guard.conn.execute(
            "UPDATE groups SET selected_node_id=?1, manual_pin=?2 WHERE id=?3",
            params![clean, pin, group_id],
        )?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn delete_group(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let affected = guard
            .conn
            .execute("DELETE FROM groups WHERE id=?1", params![id])?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn replace_groups(&self, groups: &[Group]) -> Result<(), StorageError> {
        let mut seen = HashSet::new();
        for g in groups {
            validate_group(g)?;
            if !seen.insert(g.id.clone()) {
                return Err(StorageError::Invalid("invalid or duplicate group".into()));
            }
            for nid in &g.node_ids {
                if self.get_node(nid).is_none() {
                    return Err(StorageError::Invalid(format!(
                        "group references missing node {nid:?}"
                    )));
                }
            }
        }
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let tx = guard.conn.transaction()?;
        tx.execute("DELETE FROM groups", [])?;
        for g in groups {
            let tol = if g.tolerance_ms <= 0 {
                50
            } else {
                g.tolerance_ms
            };
            let interval = if g.interval.trim().is_empty() {
                "5m"
            } else {
                g.interval.trim()
            };
            let pin = bool_int(g.manual_pin && !g.selected_node_id.trim().is_empty());
            tx.execute(
                "INSERT INTO groups(id, name, strategy, selected_node_id, manual_pin, filter, tolerance_ms, interval, priority_rule, auto_failover, failover_trigger, high_latency_ms, load_balance_shards, load_balance_mode, detour_id, sort_order)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                params![
                    g.id,
                    g.name.trim(),
                    g.strategy,
                    g.selected_node_id,
                    pin,
                    g.filter,
                    tol,
                    interval,
                    normalize_group_priority_rule(&g.priority_rule),
                    encode_group_auto_failover(g.auto_failover),
                    canonical_failover_trigger(&g.failover_trigger),
                    normalize_group_high_latency_ms(g.high_latency_ms),
                    normalize_group_load_balance_shards(g.load_balance_shards),
                    canonical_load_balance_mode(&g.load_balance_mode),
                    g.detour_id.trim(),
                    g.sort_order
                ],
            )?;
            for (i, nid) in g.node_ids.iter().enumerate() {
                tx.execute(
                    "INSERT INTO group_members(group_id, node_id, sort_order) VALUES(?1,?2,?3)",
                    params![g.id, nid, i as i32],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionRecord>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let key_slice = guard.key.as_deref().map(|k| &k[..]);
        let mut stmt = guard.conn.prepare(
            "SELECT id, name, url_sealed, include_regex, exclude_regex, upload_bytes, download_bytes, total_bytes, expire_unix, auto_update_hours, imported_count, skipped_count, warnings_json, last_updated_at FROM subscriptions ORDER BY rowid ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(decode_subscription_row(key_slice, r)?);
        }
        Ok(out)
    }

    pub fn get_subscription(&self, id: &str) -> Result<Option<SubscriptionRecord>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let key_slice = guard.key.as_deref().map(|k| &k[..]);
        let mut stmt = guard.conn.prepare(
            "SELECT id, name, url_sealed, include_regex, exclude_regex, upload_bytes, download_bytes, total_bytes, expire_unix, auto_update_hours, imported_count, skipped_count, warnings_json, last_updated_at FROM subscriptions WHERE id=?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        match rows.next()? {
            None => Ok(None),
            Some(r) => Ok(Some(decode_subscription_row(key_slice, r)?)),
        }
    }

    pub fn save_subscription(&self, rec: &SubscriptionRecord) -> Result<(), StorageError> {
        let sub_id = rec.id.trim();
        if sub_id.is_empty() || rec.name.trim().is_empty() {
            return Err(StorageError::Invalid(
                "subscription id and name are required".into(),
            ));
        }
        if sub_id.len() > 64
            || !sub_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StorageError::Invalid(
                "subscription id may only contain letters, digits, '-' and '_'".into(),
            ));
        }
        let warnings_json = serde_json::to_string(&rec.warnings)?;
        let guard = self.inner.lock().unwrap();
        let url_sealed = match guard.key.as_deref() {
            Some(k) => seal_document(&k[..], rec.url.as_bytes(), &format!("sub:{sub_id}"))?,
            None if guard.encryption_required => return Err(StorageError::Locked),
            None => rec.url.as_bytes().to_vec(),
        };
        guard.conn.execute(
            "INSERT INTO subscriptions(id, name, url_sealed, include_regex, exclude_regex, upload_bytes, download_bytes, total_bytes, expire_unix, auto_update_hours, imported_count, skipped_count, warnings_json, last_updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, url_sealed=excluded.url_sealed, include_regex=excluded.include_regex,
               exclude_regex=excluded.exclude_regex, upload_bytes=excluded.upload_bytes,
               download_bytes=excluded.download_bytes, total_bytes=excluded.total_bytes,
               expire_unix=excluded.expire_unix, auto_update_hours=excluded.auto_update_hours,
               imported_count=excluded.imported_count, skipped_count=excluded.skipped_count,
               warnings_json=excluded.warnings_json, last_updated_at=excluded.last_updated_at",
            params![
                sub_id, rec.name, url_sealed, rec.include_regex, rec.exclude_regex,
                rec.upload_bytes, rec.download_bytes, rec.total_bytes, rec.expire_unix,
                rec.auto_update_hours, rec.imported_count, rec.skipped_count, warnings_json,
                rec.last_updated_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_subscription(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let affected = guard
            .conn
            .execute("DELETE FROM subscriptions WHERE id=?1", params![id])?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn delete_subscription_with_nodes(&self, id: &str) -> Result<(), StorageError> {
        let sub_id = id.trim();
        let mut guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let key_copy = guard.key.clone();
        let key_slice = key_copy.as_deref().map(|k| &k[..]);
        let tx = guard.conn.transaction()?;
        let exists: Option<i32> = tx
            .query_row(
                "SELECT 1 FROM subscriptions WHERE id=?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StorageError::NotFound);
        }
        let mut referenced = HashSet::new();
        {
            let mut stmt = tx.prepare("SELECT id, document FROM inbounds ORDER BY rowid ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let lid: String = r.get(0)?;
                let body: Vec<u8> = r.get(1)?;
                let (plain, _) = open_document(key_slice, &body, &format!("inbound:{lid}"))?;
                if let Ok(inbound) = serde_json::from_slice::<ListenConfig>(&plain) {
                    for nid in inbound.node_ids {
                        referenced.insert(nid);
                    }
                }
            }
        }
        let id_prefix = format!("{sub_id}-");
        let allow_legacy_prefix = id_prefix.starts_with("sub-") && id_prefix.len() > "sub-".len();
        let mut to_delete = Vec::new();
        {
            let mut stmt = if allow_legacy_prefix {
                tx.prepare(
                    "SELECT id FROM nodes WHERE sub_id=?1 OR (sub_id='' AND id LIKE ?2 ESCAPE '\\')",
                )?
            } else {
                tx.prepare("SELECT id FROM nodes WHERE sub_id=?1")?
            };
            let escaped_prefix = escape_sql_like(&id_prefix);
            let like_pat = format!("{escaped_prefix}%");
            let mut rows = if allow_legacy_prefix {
                stmt.query(params![sub_id, like_pat])?
            } else {
                stmt.query(params![sub_id])?
            };
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                if !referenced.contains(&nid) {
                    to_delete.push(nid);
                }
            }
        }
        for nid in to_delete {
            tx.execute("DELETE FROM nodes WHERE id=?1", params![nid])?;
            tx.execute(
                "UPDATE groups SET selected_node_id='', manual_pin=0 WHERE selected_node_id=?1",
                params![nid],
            )?;
        }
        tx.execute("DELETE FROM subscriptions WHERE id=?1", params![sub_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_rule_sets(&self) -> Result<Vec<RuleSetRecord>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard.conn.prepare(
            "SELECT id, tag, format, source_type, url, local_path, update_interval, enabled, last_synced_at, size_bytes FROM rule_sets ORDER BY rowid ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let enabled: i32 = r.get(7)?;
            out.push(RuleSetRecord {
                id: r.get(0)?,
                tag: r.get(1)?,
                format: r.get(2)?,
                source_type: r.get(3)?,
                url: r.get(4)?,
                local_path: r.get(5)?,
                update_interval: r.get(6)?,
                enabled: enabled != 0,
                last_synced_at: r.get(8)?,
                size_bytes: r.get(9)?,
            });
        }
        Ok(out)
    }

    pub fn save_rule_set(&self, mut r: RuleSetRecord) -> Result<(), StorageError> {
        if r.id.trim().is_empty() || r.tag.trim().is_empty() {
            return Err(StorageError::Invalid(
                "rule set id and tag are required".into(),
            ));
        }
        if r.format.is_empty() {
            r.format = "binary".into();
        }
        if r.source_type.is_empty() {
            r.source_type = "remote".into();
        }
        if r.update_interval.is_empty() {
            r.update_interval = "24h".into();
        }
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        guard.conn.execute(
            "INSERT INTO rule_sets(id, tag, format, source_type, url, local_path, update_interval, enabled, last_synced_at, size_bytes)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(id) DO UPDATE SET
               tag=excluded.tag, format=excluded.format, source_type=excluded.source_type,
               url=excluded.url, local_path=excluded.local_path, update_interval=excluded.update_interval,
               enabled=excluded.enabled, last_synced_at=excluded.last_synced_at, size_bytes=excluded.size_bytes",
            params![
                r.id, r.tag, r.format, r.source_type, r.url, r.local_path,
                r.update_interval, bool_int(r.enabled), r.last_synced_at, r.size_bytes
            ],
        )?;
        Ok(())
    }

    pub fn delete_rule_set(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        let affected = guard
            .conn
            .execute("DELETE FROM rule_sets WHERE id=?1", params![id])?;
        if affected == 0 {
            return Err(StorageError::NotFound);
        }
        Ok(())
    }

    pub fn save_routing_profile(&self, p: &RoutingProfileRecord) -> Result<(), StorageError> {
        if p.id.trim().is_empty() || p.document.is_null() {
            return Err(StorageError::Invalid(
                "routing profile id and document are required".into(),
            ));
        }
        let doc = serde_json::to_string(&p.document)?;
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        guard.conn.execute(
            "INSERT INTO routing_profiles(id, document, updated_at) VALUES(?1,?2,CURRENT_TIMESTAMP)
             ON CONFLICT(id) DO UPDATE SET document=excluded.document, updated_at=CURRENT_TIMESTAMP",
            params![p.id, doc],
        )?;
        Ok(())
    }

    pub fn get_routing_profile(
        &self,
        id: &str,
    ) -> Result<Option<RoutingProfileRecord>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let row: Option<(String, String)> = guard
            .conn
            .query_row(
                "SELECT document, updated_at FROM routing_profiles WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((doc, updated_at)) => Ok(Some(RoutingProfileRecord {
                id: id.to_string(),
                document: serde_json::from_str(&doc)?,
                updated_at,
            })),
        }
    }

    pub fn delete_routing_profile(&self, id: &str) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        if guard.encryption_required && guard.key.is_none() {
            return Err(StorageError::Locked);
        }
        guard
            .conn
            .execute("DELETE FROM routing_profiles WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn add_traffic_bucket_deltas(&self, buckets: &[TrafficBucket]) -> Result<(), StorageError> {
        if buckets.is_empty() {
            return Ok(());
        }
        let mut guard = self.inner.lock().unwrap();
        let tx = guard.conn.transaction()?;
        for b in buckets {
            if b.granularity.is_empty()
                || (b.proxy_up == 0 && b.proxy_down == 0 && b.direct_up == 0 && b.direct_down == 0)
            {
                continue;
            }
            tx.execute(
                "INSERT INTO traffic_buckets(bucket_unix, granularity, proxy_up, proxy_down, direct_up, direct_down)
                 VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(bucket_unix, granularity) DO UPDATE SET
                   proxy_up = traffic_buckets.proxy_up + excluded.proxy_up,
                   proxy_down = traffic_buckets.proxy_down + excluded.proxy_down,
                   direct_up = traffic_buckets.direct_up + excluded.direct_up,
                   direct_down = traffic_buckets.direct_down + excluded.direct_down",
                params![b.bucket_unix, b.granularity, b.proxy_up, b.proxy_down, b.direct_up, b.direct_down],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_traffic_buckets(
        &self,
        granularity: &str,
        since_unix: i64,
    ) -> Result<Vec<TrafficBucket>, StorageError> {
        let guard = self.inner.lock().unwrap();
        let mut stmt = guard.conn.prepare(
            "SELECT bucket_unix, granularity, proxy_up, proxy_down, direct_up, direct_down
             FROM traffic_buckets WHERE granularity=?1 AND bucket_unix>=?2 ORDER BY bucket_unix ASC",
        )?;
        let mut rows = stmt.query(params![granularity, since_unix])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(TrafficBucket {
                bucket_unix: r.get(0)?,
                granularity: r.get(1)?,
                proxy_up: r.get(2)?,
                proxy_down: r.get(3)?,
                direct_up: r.get(4)?,
                direct_down: r.get(5)?,
            });
        }
        Ok(out)
    }

    pub fn prune_traffic_buckets(
        &self,
        granularity: &str,
        before_unix: i64,
    ) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        guard.conn.execute(
            "DELETE FROM traffic_buckets WHERE granularity=?1 AND bucket_unix<?2",
            params![granularity, before_unix],
        )?;
        Ok(())
    }

    pub fn clear_traffic_buckets(&self) -> Result<(), StorageError> {
        let guard = self.inner.lock().unwrap();
        guard.conn.execute("DELETE FROM traffic_buckets", [])?;
        Ok(())
    }
}

fn initialize_schema(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(&format!(
        "PRAGMA foreign_keys=ON;
        PRAGMA journal_mode=WAL;
        PRAGMA wal_autocheckpoint=64;
        PRAGMA journal_size_limit=524288;
        PRAGMA secure_delete=ON;
        PRAGMA busy_timeout=5000;
        PRAGMA cache_size=-1024;
        PRAGMA mmap_size=0;
        PRAGMA wal_checkpoint(TRUNCATE);
        CREATE TABLE IF NOT EXISTS schema_migrations(
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        INSERT OR IGNORE INTO schema_migrations(version) VALUES({SCHEMA_VERSION});
        CREATE TABLE IF NOT EXISTS nodes(
            id TEXT PRIMARY KEY,
            sub_id TEXT NOT NULL DEFAULT '',
            name TEXT NOT NULL DEFAULT '',
            user_alias TEXT NOT NULL DEFAULT '',
            favorite INTEGER NOT NULL DEFAULT 0,
            protocol TEXT NOT NULL DEFAULT '',
            engine_pref TEXT NOT NULL DEFAULT 'auto',
            address TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            insecure_tls INTEGER NOT NULL DEFAULT 0,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            sealed_credentials BLOB NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS nodes_sub_idx ON nodes(sub_id);
        CREATE TABLE IF NOT EXISTS subscriptions(
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            url_sealed BLOB NOT NULL,
            include_regex TEXT NOT NULL DEFAULT '',
            exclude_regex TEXT NOT NULL DEFAULT '',
            upload_bytes INTEGER NOT NULL DEFAULT 0,
            download_bytes INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            expire_unix INTEGER NOT NULL DEFAULT 0,
            auto_update_hours INTEGER NOT NULL DEFAULT 0,
            imported_count INTEGER NOT NULL DEFAULT 0,
            skipped_count INTEGER NOT NULL DEFAULT 0,
            warnings_json TEXT NOT NULL DEFAULT '[]',
            last_updated_at TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS inbounds(
            id TEXT PRIMARY KEY,
            document BLOB NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS settings(
            key TEXT PRIMARY KEY,
            document BLOB NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS groups(
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            strategy TEXT NOT NULL DEFAULT 'selector',
            selected_node_id TEXT NOT NULL DEFAULT '',
            manual_pin INTEGER NOT NULL DEFAULT 0,
            filter TEXT NOT NULL DEFAULT '',
            tolerance_ms INTEGER NOT NULL DEFAULT 50,
            interval TEXT NOT NULL DEFAULT '5m',
            priority_rule TEXT NOT NULL DEFAULT '',
            auto_failover INTEGER NOT NULL DEFAULT -1,
            failover_trigger TEXT NOT NULL DEFAULT '',
            high_latency_ms INTEGER NOT NULL DEFAULT 0,
            load_balance_shards INTEGER NOT NULL DEFAULT 0,
            load_balance_mode TEXT NOT NULL DEFAULT '',
            detour_id TEXT NOT NULL DEFAULT '',
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS group_members(
            group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
            sort_order INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(group_id, node_id)
        );
        CREATE INDEX IF NOT EXISTS group_members_node_idx ON group_members(node_id);
        CREATE TABLE IF NOT EXISTS routing_profiles(
            id TEXT PRIMARY KEY,
            document TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS rule_sets(
            id TEXT PRIMARY KEY,
            tag TEXT NOT NULL UNIQUE,
            format TEXT NOT NULL DEFAULT 'binary',
            source_type TEXT NOT NULL DEFAULT 'remote',
            url TEXT NOT NULL DEFAULT '',
            local_path TEXT NOT NULL DEFAULT '',
            update_interval TEXT NOT NULL DEFAULT '24h',
            enabled INTEGER NOT NULL DEFAULT 1,
            last_synced_at TEXT NOT NULL DEFAULT '',
            size_bytes INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS traffic_buckets(
            bucket_unix INTEGER NOT NULL,
            granularity TEXT NOT NULL,
            proxy_up INTEGER NOT NULL DEFAULT 0,
            proxy_down INTEGER NOT NULL DEFAULT 0,
            direct_up INTEGER NOT NULL DEFAULT 0,
            direct_down INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(bucket_unix, granularity)
        );
        CREATE INDEX IF NOT EXISTS traffic_buckets_gran_idx ON traffic_buckets(granularity, bucket_unix);"
    ))?;

    ensure_column(conn, "groups", "priority_rule", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(
        conn,
        "groups",
        "auto_failover",
        "INTEGER NOT NULL DEFAULT -1",
    )?;
    ensure_column(conn, "groups", "detour_id", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "groups", "manual_pin", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(
        conn,
        "groups",
        "failover_trigger",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "groups",
        "high_latency_ms",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column(
        conn,
        "groups",
        "load_balance_shards",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column(
        conn,
        "groups",
        "load_balance_mode",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "subscriptions",
        "include_regex",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        conn,
        "subscriptions",
        "exclude_regex",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, col: &str, def: &str) -> Result<(), StorageError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let name: String = r.get(1)?;
        if name == col {
            return Ok(());
        }
    }
    drop(rows);
    drop(stmt);
    conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"), [])?;
    Ok(())
}

fn detect_existing_encryption(conn: &Connection) -> bool {
    let has_sec: bool = conn
        .query_row(
            "SELECT 1 FROM settings WHERE key IN ('security.account', ?1) LIMIT 1",
            params![VAULT_SENTINEL_KEY],
            |_| Ok(true),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or(false);
    if has_sec {
        return true;
    }
    let has_sealed_doc = |sql: &str| -> bool {
        let Ok(mut stmt) = conn.prepare(sql) else {
            return false;
        };
        let Ok(mut rows) = stmt.query([]) else {
            return false;
        };
        while let Ok(Some(r)) = rows.next() {
            if let Ok(body) = r.get::<_, Vec<u8>>(0) {
                if serde_json::from_slice::<crate::crypto::SealedDocument>(&body)
                    .map(|d| d.encrypted)
                    .unwrap_or(false)
                {
                    return true;
                }
            }
        }
        false
    };
    has_sealed_doc("SELECT sealed_credentials FROM nodes LIMIT 8")
        || has_sealed_doc("SELECT document FROM inbounds LIMIT 8")
        || has_sealed_doc("SELECT url_sealed FROM subscriptions LIMIT 8")
}

fn escape_sql_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn encode_node(
    key: Option<&[u8]>,
    encryption_required: bool,
    n: &Node,
) -> Result<Vec<u8>, StorageError> {
    let body = serde_json::to_vec(n)?;
    match key {
        Some(k) => Ok(seal_document(k, &body, &format!("node:{}", n.id))?),
        None if encryption_required => Err(StorageError::Locked),
        None => Ok(body),
    }
}

fn encode_inbound(
    key: Option<&[u8]>,
    encryption_required: bool,
    l: &ListenConfig,
) -> Result<Vec<u8>, StorageError> {
    let body = serde_json::to_vec(l)?;
    match key {
        Some(k) => Ok(seal_document(k, &body, &format!("inbound:{}", l.id))?),
        None if encryption_required => Err(StorageError::Locked),
        None => Ok(body),
    }
}

fn decode_node_row(key: Option<&[u8]>, r: &rusqlite::Row<'_>) -> Result<Node, StorageError> {
    let id: String = r.get(0)?;
    let sub_id: String = r.get(1)?;
    let user_alias: String = r.get(2)?;
    let favorite: i32 = r.get(3)?;
    let engine_pref: String = r.get(4)?;
    let latency: i32 = r.get(5)?;
    let body: Vec<u8> = r.get(6)?;
    let (plain, _) = open_document(key, &body, &format!("node:{id}"))?;
    let mut n: Node = serde_json::from_slice(&plain)?;
    if n.sub_id.is_empty() && !sub_id.is_empty() {
        n.sub_id = sub_id;
    }
    if n.user_alias.is_empty() && !user_alias.is_empty() {
        n.user_alias = user_alias;
    }
    if !n.favorite && favorite != 0 {
        n.favorite = true;
    }
    if n.engine_pref.is_empty() && !engine_pref.is_empty() {
        n.engine_pref = engine_pref;
    }
    if n.latency == 0 && latency != 0 {
        n.latency = latency;
    }
    Ok(n)
}

fn decode_subscription_row(
    key: Option<&[u8]>,
    r: &rusqlite::Row<'_>,
) -> Result<SubscriptionRecord, StorageError> {
    let id: String = r.get(0)?;
    let url_sealed: Vec<u8> = r.get(2)?;
    let warnings_json: String = r.get(12)?;
    let (url_plain, _) = open_document(key, &url_sealed, &format!("sub:{id}"))?;
    let url = String::from_utf8_lossy(&url_plain).into_owned();
    let warnings: Vec<String> = serde_json::from_str(&warnings_json).unwrap_or_default();
    Ok(SubscriptionRecord {
        id,
        name: r.get(1)?,
        url,
        include_regex: r.get(3)?,
        exclude_regex: r.get(4)?,
        upload_bytes: r.get(5)?,
        download_bytes: r.get(6)?,
        total_bytes: r.get(7)?,
        expire_unix: r.get(8)?,
        auto_update_hours: r.get(9)?,
        imported_count: r.get(10)?,
        skipped_count: r.get(11)?,
        warnings,
        last_updated_at: r.get(13)?,
    })
}

fn upsert_node_tx(
    tx: &rusqlite::Transaction<'_>,
    key: Option<&[u8]>,
    encryption_required: bool,
    insert_only: bool,
    n: &Node,
) -> Result<(), StorageError> {
    let body = encode_node(key, encryption_required, n)?;
    if insert_only {
        tx.execute(
            "INSERT INTO nodes(id, sub_id, name, user_alias, favorite, protocol, engine_pref, address, port, insecure_tls, latency_ms, sealed_credentials)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                n.id, n.sub_id, n.name, n.user_alias, bool_int(n.favorite),
                n.protocol.as_str(), engine_pref_or_default(&n.engine_pref),
                n.address, n.port, bool_int(n.allow_insecure), n.latency, body
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO nodes(id, sub_id, name, user_alias, favorite, protocol, engine_pref, address, port, insecure_tls, latency_ms, sealed_credentials, updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,CURRENT_TIMESTAMP)
             ON CONFLICT(id) DO UPDATE SET
               sub_id=excluded.sub_id, name=excluded.name, user_alias=excluded.user_alias,
               favorite=excluded.favorite, protocol=excluded.protocol, engine_pref=excluded.engine_pref,
               address=excluded.address, port=excluded.port, insecure_tls=excluded.insecure_tls,
               latency_ms=excluded.latency_ms, sealed_credentials=excluded.sealed_credentials,
               updated_at=CURRENT_TIMESTAMP",
            params![
                n.id, n.sub_id, n.name, n.user_alias, bool_int(n.favorite),
                n.protocol.as_str(), engine_pref_or_default(&n.engine_pref),
                n.address, n.port, bool_int(n.allow_insecure), n.latency, body
            ],
        )?;
    }
    Ok(())
}

fn validate_restore(nodes: &[Node], listeners: &[ListenConfig]) -> Result<(), StorageError> {
    let mut ids = HashSet::new();
    for n in nodes {
        if n.id.is_empty() || !ids.insert(n.id.as_str()) {
            return Err(StorageError::Invalid("invalid or duplicate node".into()));
        }
        n.validate().map_err(StorageError::Invalid)?;
    }
    let mut lids = HashSet::new();
    for l in listeners {
        if l.id.is_empty()
            || !lids.insert(l.id.as_str())
            || l.port < 1
            || l.port > 65535
            || l.address.is_empty()
            || !matches!(l.protocol.as_str(), "http" | "socks" | "mixed")
        {
            return Err(StorageError::Invalid("invalid listener".into()));
        }
        for nid in &l.node_ids {
            if !ids.contains(nid.as_str()) {
                return Err(StorageError::Invalid("missing listener node".into()));
            }
        }
    }
    Ok(())
}

pub fn canonical_group_strategy(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "manual" => "selector".into(),
        "latency" => "urltest".into(),
        "loadbalance" | "load-balance" | "hash" => "loadbalance".into(),
        other => other.into(),
    }
}

pub fn canonical_failover_trigger(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "unavailable_only" | "fail_only" => "unavailable_only",
        "high_latency_or_unavailable" | "latency_or_fail" => "high_latency_or_unavailable",
        _ => "",
    }
}

fn normalize_group_priority_rule(raw: &str) -> &'static str {
    match raw.trim() {
        "latency_first" => "latency_first",
        "speed_first" => "speed_first",
        "hybrid_score" => "latency_first",
        _ => "",
    }
}

fn normalize_group_high_latency_ms(ms: i32) -> i32 {
    if ms <= 0 {
        0
    } else {
        ms.clamp(100, 10000)
    }
}

pub fn normalize_group_load_balance_shards(n: i32) -> i32 {
    if n <= 0 {
        0
    } else {
        n.min(MAX_LOAD_BALANCE_NODES_LIMIT)
    }
}

/// Resolves the maximum active shard count for legacy regex-sharded `domain_hash` fallback.
/// `0` means all healthy nodes (bounded by the 36-bucket regex alphabet).
pub fn effective_group_load_balance_shards(n: i32) -> i32 {
    let norm = normalize_group_load_balance_shards(n);
    if norm <= 0 {
        MAX_LOAD_BALANCE_SHARDS_LIMIT
    } else {
        norm.min(MAX_LOAD_BALANCE_SHARDS_LIMIT)
    }
}

pub fn canonical_load_balance_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => "random",
        "round_robin" | "round-robin" | "rr" => "round_robin",
        "domain_hash" | "domain-hash" => "domain_hash",
        _ => "",
    }
}

pub fn effective_group_load_balance_mode(raw: &str) -> &'static str {
    match canonical_load_balance_mode(raw) {
        "random" => "random",
        "round_robin" => "round_robin",
        _ => "domain_hash",
    }
}

fn validate_group(g: &Group) -> Result<(), StorageError> {
    if g.id.trim().is_empty() || g.name.trim().is_empty() {
        return Err(StorageError::Invalid(
            "group ID and name are required".into(),
        ));
    }
    match canonical_group_strategy(&g.strategy).as_str() {
        "selector" | "urltest" | "failover" | "loadbalance" => Ok(()),
        _ => Err(StorageError::Invalid(
            "group strategy must be selector, urltest, failover, or loadbalance".into(),
        )),
    }
}

fn encode_group_auto_failover(v: Option<bool>) -> i32 {
    match v {
        None => -1,
        Some(true) => 1,
        Some(false) => 0,
    }
}

fn decode_group_auto_failover(raw: i32) -> Option<bool> {
    if raw < 0 {
        None
    } else {
        Some(raw > 0)
    }
}

fn bool_int(b: bool) -> i32 {
    if b {
        1
    } else {
        0
    }
}

fn engine_pref_or_default(pref: &str) -> &str {
    match pref {
        "sing-box" | "xray" => pref,
        _ => "auto",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_locks_closed_and_verifies_empty_db_vault_sentinel() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("prismray.db");
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];

        let st = Store::open(&db).unwrap();
        st.unlock(&k1).unwrap();
        st.put_secret("k", b"v").unwrap();
        st.lock();
        assert!(matches!(
            st.put_secret("k", b"v2"),
            Err(StorageError::Locked)
        ));
        assert!(matches!(st.get_secret("k"), Err(StorageError::Locked)));
        let n = Node {
            id: "n1".into(),
            name: "N1".into(),
            protocol: crate::config::Protocol::Trojan,
            address: "198.51.100.1".into(),
            port: 443,
            password: "pw".into(),
            ..Default::default()
        };
        assert!(matches!(st.add_node(&n), Err(StorageError::Locked)));
        drop(st);

        let st2 = Store::open(&db).unwrap();
        assert!(
            st2.unlock(&k2).is_err(),
            "wrong key must be rejected via persisted vault sentinel"
        );
        st2.unlock(&k1).unwrap();
        assert_eq!(st2.get_secret("k").unwrap().unwrap().as_slice(), b"v");

        // Also verify empty DB rejects wrong key via sentinel.
        let db_empty = dir.path().join("empty.db");
        let st_e = Store::open(&db_empty).unwrap();
        st_e.unlock(&k1).unwrap();
        drop(st_e);
        let st_e2 = Store::open(&db_empty).unwrap();
        assert!(
            st_e2.unlock(&k2).is_err(),
            "wrong key must be rejected via persisted vault sentinel even on empty DB"
        );
        st_e2.unlock(&k1).unwrap();
    }

    #[test]
    fn locked_store_rejects_group_ruleset_and_profile_writes() {
        let dir = tempfile::TempDir::new().unwrap();
        let st = Store::open(&dir.path().join("locked.db")).unwrap();
        let k = [0x33u8; 32];
        st.unlock(&k).unwrap();
        st.lock();

        let grp = Group {
            id: "g1".into(),
            name: "G1".into(),
            strategy: "selector".into(),
            ..Default::default()
        };
        assert!(matches!(
            st.save_group(grp.clone()),
            Err(StorageError::Locked)
        ));
        assert!(matches!(st.delete_group("g1"), Err(StorageError::Locked)));
        assert!(matches!(
            st.reorder_groups(&["g1".into()]),
            Err(StorageError::Locked)
        ));
        assert!(matches!(
            st.replace_groups(&[grp]),
            Err(StorageError::Locked)
        ));

        let rs = RuleSetRecord {
            id: "rs1".into(),
            tag: "rs1".into(),
            format: "binary".into(),
            source_type: "remote".into(),
            url: "https://example.com/rs.srs".into(),
            local_path: String::new(),
            update_interval: "24h".into(),
            enabled: true,
            last_synced_at: String::new(),
            size_bytes: 0,
        };
        assert!(matches!(st.save_rule_set(rs), Err(StorageError::Locked)));
        assert!(matches!(
            st.delete_rule_set("rs1"),
            Err(StorageError::Locked)
        ));

        let prof = RoutingProfileRecord {
            id: "default".into(),
            document: serde_json::json!({"mode": "rule"}),
            updated_at: String::new(),
        };
        assert!(matches!(
            st.save_routing_profile(&prof),
            Err(StorageError::Locked)
        ));
        assert!(matches!(
            st.delete_routing_profile("default"),
            Err(StorageError::Locked)
        ));
    }
}
