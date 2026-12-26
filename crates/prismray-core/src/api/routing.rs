// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use url::Url;

use crate::config::models::Node;
use crate::ruleset::{
    builtin_rule_sets, default_common_custom_rules, migrate_builtin_ruleset_url, mirror_urls,
    simulate_with_bypass_targets, ProxyNodeBypassTarget, RoutingProfile, RuleSetSpec,
    SimulationInput, SimulationResult,
};
use crate::singbox::compiler::{effective_load_balance_shards, group_uses_any_native_load_balance};
use crate::singbox::route::{domain_hash_shard_index, is_load_balance_affinity_domain};
use crate::storage::{
    canonical_group_strategy, effective_group_load_balance_mode,
    normalize_group_load_balance_shards, RoutingProfileRecord, RuleSetRecord, StorageError,
};
use crate::xray::preferences::Preferences;

use super::ssrf::{is_ssrf_error_msg, validate_fetch_target_url_with_options};
use super::tailscale::TAILSCALE_SETTING_KEY;
use super::{new_random_id, ApiError, ApiServer};

pub const ACTIVE_PROFILE_SETTING_KEY: &str = "routing.active_profile_id";
pub const PROFILES_META_SETTING_KEY: &str = "routing.profiles_meta";
pub const DEFAULT_PROFILE_ID: &str = "default";
const DELETED_BUILTIN_RULESETS_KEY: &str = "rulesets.deleted_builtins";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RoutingProfileMeta {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preferred_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preferred_group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingProfileSummary {
    #[serde(flatten)]
    pub meta: RoutingProfileMeta,
    pub active: bool,
    pub mode: String,
    pub custom_rule_count: usize,
    // Omit on read failure so consumers can decline unsafe bulk changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_outbounds: Option<Vec<String>>,
    pub fake_ip: bool,
    pub kill_switch: bool,
    pub bypass_cn: bool,
    pub block_ads: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedNodeIpEntry {
    pub ips: Vec<String>,
    pub seen_at: HashMap<String, Instant>,
    pub updated_at: Instant,
}

// Keep disabled rules too. Reactivating a saved profile must preserve its routes.
fn profile_outbounds(profile: &RoutingProfile) -> Vec<String> {
    let mut targets: Vec<_> = std::iter::once(profile.custom_final_outbound.as_str())
        .chain(profile.custom_rules.iter().map(|r| r.outbound.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// Canonicalizes the deepest existing ancestor of `path` and re-appends any non-existent
/// trailing components so symlinked directories are resolved even when the leaf file does
/// not exist yet.
fn canonicalize_deepest_ancestor(path: &Path) -> Result<PathBuf, String> {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent.to_path_buf();
    }
    let mut resolved = if cur.exists() {
        std::fs::canonicalize(&cur)
            .map_err(|e| format!("failed to canonicalize {}: {e}", cur.display()))?
    } else {
        clean_lexical(&cur)
    };
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

pub fn sanitize_ruleset_path(
    base_dir: &Path,
    tag_or_id: &str,
    raw_path: &str,
) -> Result<String, String> {
    let abs_base =
        std::path::absolute(base_dir).map_err(|e| format!("invalid rule set directory: {e}"))?;
    let candidate = if raw_path.trim().is_empty() {
        let mut safe_name = tag_or_id
            .trim()
            .replace(['/', '\\'], "_")
            .replace("..", "_");
        if safe_name.is_empty() || safe_name == "." {
            return Err("invalid rule set tag/id".into());
        }
        if !safe_name.ends_with(".srs") && !safe_name.ends_with(".json") {
            safe_name.push_str(".srs");
        }
        abs_base.join(safe_name)
    } else {
        let p = Path::new(raw_path.trim());
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            abs_base.join(p)
        }
    };
    let abs_cand =
        std::path::absolute(&candidate).map_err(|e| format!("invalid rule set path: {e}"))?;
    let clean_base = clean_lexical(&abs_base);
    let clean_cand = clean_lexical(&abs_cand);
    let rel = match clean_cand.strip_prefix(&clean_base) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
        _ => {
            return Err(format!(
                "rule set local_path must stay inside {}",
                clean_base.display()
            ));
        }
    };
    // Reject any symlink component inside base_dir (including an existing symlink leaf or subdir).
    let mut walk = clean_base.clone();
    for comp in rel.components() {
        walk.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&walk) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "rule set local_path must not traverse symlinks: {}",
                    walk.display()
                ));
            }
        }
    }
    let canon_base = canonicalize_deepest_ancestor(&clean_base)?;
    let canon_cand = canonicalize_deepest_ancestor(&clean_cand)?;
    match canon_cand.strip_prefix(&canon_base) {
        Ok(canon_rel) if !canon_rel.as_os_str().is_empty() => {
            Ok(clean_cand.to_string_lossy().into_owned())
        }
        _ => Err(format!(
            "rule set local_path must stay inside {}",
            clean_base.display()
        )),
    }
}

fn clean_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

pub fn validate_ruleset_url(raw_url: &str) -> Result<String, String> {
    let u = Url::parse(raw_url.trim())
        .map_err(|_| "rule set URL must be a valid http(s) URL".to_string())?;
    if (u.scheme() != "http" && u.scheme() != "https") || u.host_str().unwrap_or("").is_empty() {
        return Err("rule set URL must be a valid http(s) URL".into());
    }
    Ok(u.to_string())
}

pub fn parse_ruleset_update_interval(raw: &str) -> Duration {
    let secs = crate::ruleset::parse_go_duration_secs(raw.trim()).unwrap_or(0.0);
    if secs <= 0.0 {
        return Duration::from_secs(24 * 3600);
    }
    let d = Duration::from_secs_f64(secs);
    let min_d = Duration::from_secs(3600);
    let max_d = Duration::from_secs(30 * 24 * 3600);
    d.clamp(min_d, max_d)
}

pub fn sync_routing_from_preferences(
    mut profile: RoutingProfile,
    p: &Preferences,
) -> RoutingProfile {
    match p.mode.as_str() {
        "global" | "direct" | "rule" => profile.mode = p.mode.clone(),
        "bypass-lan" => {
            profile.mode = "rule".into();
            profile.bypass_lan = true;
        }
        "bypass-cn" => {
            profile.mode = "rule".into();
            profile.bypass_cn = true;
        }
        _ => {}
    }
    match p.log_level.as_str() {
        "debug" | "info" | "error" => profile.log_level = p.log_level.clone(),
        "warning" => profile.log_level = "warn".into(),
        _ => {}
    }
    match p.domain_strategy.as_str() {
        "AsIs" => profile.domain_strategy = "as_is".into(),
        "IPIfNonMatch" | "IPOnDemand" => profile.domain_strategy = "prefer_ipv4".into(),
        _ => {}
    }
    if let Some(first) = p.dns_servers.first() {
        if !first.trim().is_empty() {
            profile.remote_dns = first.trim().to_string();
        }
    }
    profile.normalize();
    profile
}

fn build_template_routing_profile(
    template: &str,
    base: &RoutingProfile,
    android_power: bool,
) -> RoutingProfile {
    let mut p = match template.trim().to_ascii_lowercase().as_str() {
        "office" => {
            let mut d = RoutingProfile::default_profile();
            d.mode = "rule".into();
            d.bypass_lan = true;
            d.allow_lan_broadcast = true;
            d.bypass_cn = true;
            d.block_ads = true;
            d.fake_ip = false;
            d
        }
        "home" => {
            let mut d = RoutingProfile::default_profile();
            d.mode = "rule".into();
            d.bypass_lan = true;
            d.allow_lan_broadcast = false;
            d.bypass_cn = true;
            d.block_ads = true;
            d.fake_ip = false;
            d
        }
        "travel" => {
            let mut d = RoutingProfile::default_profile();
            d.mode = "global".into();
            d.rule_strategy = "custom".into();
            d.custom_final_outbound = "proxy".into();
            d.bypass_lan = true;
            d.allow_lan_broadcast = false;
            d.bypass_cn = false;
            d.block_ads = true;
            d.kill_switch = Some(true);
            d.outage_policy = "kill_switch".into();
            d.webrtc_mode = "block".into();
            d
        }
        _ => base.clone(),
    };
    if android_power && p.log_level.trim() == "info" {
        p.log_level = "warn".into();
    }
    p.normalize();
    p
}

fn merge_observed_node_ips(
    prev: Option<&ResolvedNodeIpEntry>,
    fresh: &[String],
    now: Instant,
) -> ResolvedNodeIpEntry {
    let rolling_window = Duration::from_secs(6 * 3600);
    const MAX_IPS_PER_DOMAIN: usize = 24;
    let mut seen_at: HashMap<String, Instant> = HashMap::new();
    if let Some(p) = prev {
        for (ip, ts) in &p.seen_at {
            if now.saturating_duration_since(*ts) <= rolling_window {
                seen_at.insert(ip.clone(), *ts);
            }
        }
        if p.seen_at.is_empty()
            && !p.ips.is_empty()
            && now.saturating_duration_since(p.updated_at) <= rolling_window
        {
            for ip in &p.ips {
                seen_at.insert(ip.clone(), p.updated_at);
            }
        }
    }
    for ip in fresh {
        seen_at.insert(ip.clone(), now);
    }
    if seen_at.len() > MAX_IPS_PER_DOMAIN {
        let mut recs: Vec<(String, Instant)> = seen_at.into_iter().collect();
        recs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        recs.truncate(MAX_IPS_PER_DOMAIN);
        seen_at = recs.into_iter().collect();
    }
    let mut ips: Vec<String> = seen_at.keys().cloned().collect();
    ips.sort();
    ResolvedNodeIpEntry {
        ips,
        seen_at,
        updated_at: now,
    }
}

pub fn build_proxy_node_bypass_targets(
    nodes: &[Node],
    resolved: &HashMap<String, Vec<String>>,
) -> Vec<ProxyNodeBypassTarget> {
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        let host = n
            .address
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            continue;
        }
        let mut port_ranges = Vec::new();
        if !n.hop_ports.trim().is_empty() {
            for tok in n.hop_ports.split(',') {
                let clean = tok.trim();
                if !clean.is_empty() {
                    port_ranges.push(clean.to_string());
                }
            }
        }
        let (domain, ips) = if let Ok(ip) = host.parse::<IpAddr>() {
            (String::new(), vec![ip.to_string()])
        } else {
            (host, resolved.get(&n.id).cloned().unwrap_or_default())
        };
        out.push(ProxyNodeBypassTarget {
            domain,
            ips,
            port: n.port,
            port_ranges,
        });
    }
    out
}

pub fn should_reload_for_proxy_node_bypass_change(
    compiled: &HashMap<String, HashSet<String>>,
    after: &HashMap<String, Vec<String>>,
    nodes: &[Node],
) -> bool {
    const MAX_AUTO_RESTART_IPS_PER_NODE: usize = 6;
    let sub_nodes: HashSet<&str> = nodes
        .iter()
        .filter(|n| !n.sub_id.trim().is_empty())
        .map(|n| n.id.as_str())
        .collect();
    for (id, ips) in after {
        if sub_nodes.contains(id.as_str())
            || ips.is_empty()
            || ips.len() >= MAX_AUTO_RESTART_IPS_PER_NODE
        {
            continue;
        }
        let prev = compiled.get(id);
        if prev
            .map(|s| s.len() >= MAX_AUTO_RESTART_IPS_PER_NODE)
            .unwrap_or(false)
        {
            continue;
        }
        for ip in ips {
            if !prev.map(|s| s.contains(ip)).unwrap_or(false) {
                return true;
            }
        }
    }
    false
}

impl ApiServer {
    pub fn rule_set_dir(&self) -> PathBuf {
        let data_dir = self.runtime_dir();
        if let Some(cfg) = self.config_snapshot() {
            let raw = cfg.sing_box.rule_set_dir.trim();
            if !raw.is_empty() {
                let p = Path::new(raw);
                if p.is_absolute() {
                    return p.to_path_buf();
                }
                if !data_dir.as_os_str().is_empty() {
                    return data_dir.join(p);
                }
                return p.to_path_buf();
            }
        }
        if !data_dir.as_os_str().is_empty() {
            return data_dir.join("rulesets");
        }
        std::env::temp_dir().join("rulesets")
    }

    pub fn active_routing_profile_id(&self) -> String {
        let id = self
            .state_mu
            .read()
            .unwrap()
            .active_profile_id
            .trim()
            .to_string();
        if id.is_empty() {
            DEFAULT_PROFILE_ID.into()
        } else {
            id
        }
    }

    pub fn invalidate_routing_profile_cache(&self) {
        *self.routing_cache_mu.write().unwrap() = None;
    }

    pub fn set_active_routing_profile_id(&self, id: &str) {
        let clean = id.trim();
        let next = if clean.is_empty() {
            DEFAULT_PROFILE_ID
        } else {
            clean
        };
        self.state_mu.write().unwrap().active_profile_id = next.to_string();
        self.invalidate_routing_profile_cache();
    }

    pub fn routing_profile_by_id(&self, id: &str) -> Result<RoutingProfile, String> {
        let clean = if id.trim().is_empty() {
            DEFAULT_PROFILE_ID
        } else {
            id.trim()
        };
        let mut profile = RoutingProfile::default_profile();
        if self.is_android_power_mode() {
            profile.log_level = "warn".into();
        }
        let rec = self
            .store
            .get_routing_profile(clean)
            .map_err(|e| e.to_string())?;
        let Some(rec) = rec else {
            return Ok(profile);
        };
        if rec.document.is_null() {
            return Ok(profile);
        }
        match serde_json::from_value::<RoutingProfile>(rec.document) {
            Ok(mut parsed) => {
                parsed.normalize();
                Ok(parsed)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn routing_profile(&self) -> Result<RoutingProfile, String> {
        let id = self.active_routing_profile_id();
        let rev = self.store.change_counter();
        {
            let cache = self.routing_cache_mu.read().unwrap();
            if let Some((cached_rev, ref cached_id, ref cached_profile)) = *cache {
                if cached_rev == rev && cached_id == &id {
                    return Ok(cached_profile.clone());
                }
            }
        }
        let mut profile = RoutingProfile::default_profile();
        if self.is_android_power_mode() {
            profile.log_level = "warn".into();
        }
        let rec = self
            .store
            .get_routing_profile(&id)
            .map_err(|e| e.to_string())?;
        let Some(rec) = rec else {
            self.set_cached_routing_mode(&profile.mode);
            *self.routing_cache_mu.write().unwrap() =
                Some((self.store.change_counter(), id, profile.clone()));
            return Ok(profile);
        };
        if rec.document.is_null() {
            self.set_cached_routing_mode(&profile.mode);
            *self.routing_cache_mu.write().unwrap() =
                Some((self.store.change_counter(), id, profile.clone()));
            return Ok(profile);
        }
        let mut parsed: RoutingProfile =
            serde_json::from_value(rec.document).map_err(|e| e.to_string())?;
        parsed.normalize();

        // One-time migration: legacy dns.google -> literal-IP 1.1.1.1
        if !self
            .migrated_remote_dns_once
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let migrated: Option<bool> = self
                .store
                .get_setting("migrations.remote_dns_cf_v1")
                .ok()
                .flatten();
            if !migrated.unwrap_or(false) {
                if parsed
                    .remote_dns
                    .trim()
                    .eq_ignore_ascii_case("https://dns.google/dns-query")
                {
                    parsed.remote_dns = "https://1.1.1.1/dns-query".into();
                    let _ = self.save_routing_profile(parsed.clone());
                }
                let _ = self.store.put_setting("migrations.remote_dns_cf_v1", &true);
            }
            self.migrated_remote_dns_once
                .store(true, std::sync::atomic::Ordering::Release);
        }

        // One-time Android battery migration: info -> warn
        if self.is_android_power_mode()
            && !self
                .migrated_android_power_once
                .load(std::sync::atomic::Ordering::Acquire)
        {
            let power_mig: Option<bool> = self
                .store
                .get_setting("migrations.android_power_v1")
                .ok()
                .flatten();
            if !power_mig.unwrap_or(false) {
                if parsed.log_level.trim().eq_ignore_ascii_case("info") {
                    parsed.log_level = "warn".into();
                    let _ = self.save_routing_profile(parsed.clone());
                }
                let _ = self.store.put_setting("migrations.android_power_v1", &true);
            }
            self.migrated_android_power_once
                .store(true, std::sync::atomic::Ordering::Release);
        }

        self.set_cached_routing_mode(&parsed.mode);
        *self.routing_cache_mu.write().unwrap() =
            Some((self.store.change_counter(), id, parsed.clone()));
        Ok(parsed)
    }

    pub fn save_routing_profile_by_id(
        &self,
        id: &str,
        mut profile: RoutingProfile,
    ) -> Result<(), String> {
        let clean = if id.trim().is_empty() {
            DEFAULT_PROFILE_ID
        } else {
            id.trim()
        };
        profile.normalize();
        let val = serde_json::to_value(&profile).map_err(|e| e.to_string())?;
        self.store
            .save_routing_profile(&RoutingProfileRecord {
                id: clean.to_string(),
                document: val,
                updated_at: String::new(),
            })
            .map_err(|e| e.to_string())?;
        if clean == self.active_routing_profile_id() {
            self.set_cached_routing_mode(&profile.mode);
            *self.routing_cache_mu.write().unwrap() =
                Some((self.store.change_counter(), clean.to_string(), profile));
        } else {
            self.invalidate_routing_profile_cache();
        }
        Ok(())
    }

    pub fn save_routing_profile(&self, profile: RoutingProfile) -> Result<(), String> {
        let id = self.active_routing_profile_id();
        self.save_routing_profile_by_id(&id, profile)
    }

    pub fn maybe_seed_common_rules(&self) {
        let data_dir = self.store.path().parent().unwrap_or_else(|| Path::new(""));
        if data_dir.as_os_str().is_empty() || data_dir == Path::new(".") {
            return;
        }
        let marker = data_dir.join(".seed-common-rules");
        if !marker.exists() {
            return;
        }
        if let Ok(mut profile) = self.routing_profile() {
            if profile.custom_rules.is_empty() {
                profile.custom_rules = default_common_custom_rules();
                profile.custom_rules_enabled = Some(true);
                let count = profile.custom_rules.len();
                if self.save_routing_profile(profile).is_ok() {
                    self.ensure_orchestrator().append_log(
                        "system",
                        "info",
                        &format!("已自动初始化 {count} 条常用可视化分流规则"),
                    );
                }
            }
        }
        let _ = std::fs::remove_file(marker);
    }

    pub fn list_profile_metas(&self) -> Result<Vec<RoutingProfileMeta>, String> {
        let mut metas: Vec<RoutingProfileMeta> = self
            .store
            .get_setting(PROFILES_META_SETTING_KEY)
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        if metas.is_empty() {
            let now = Utc::now().to_rfc3339();
            metas.push(RoutingProfileMeta {
                id: DEFAULT_PROFILE_ID.into(),
                name: "Default".into(),
                created_at: now.clone(),
                updated_at: now,
                ..Default::default()
            });
        }
        let active_id = self.active_routing_profile_id();
        if !metas.iter().any(|m| m.id == active_id) {
            let fallback = metas[0].id.clone();
            self.set_active_routing_profile_id(&fallback);
            let _ = self
                .store
                .put_setting(ACTIVE_PROFILE_SETTING_KEY, &fallback);
        }
        Ok(metas)
    }

    pub fn save_profile_metas(&self, metas: &[RoutingProfileMeta]) -> Result<(), String> {
        self.store
            .put_setting(PROFILES_META_SETTING_KEY, metas)
            .map_err(|e| e.to_string())
    }

    pub fn profile_summaries(&self) -> Result<(Vec<RoutingProfileSummary>, String), String> {
        let metas = self.list_profile_metas()?;
        let active_id = self.active_routing_profile_id();
        let mut out = Vec::with_capacity(metas.len());
        for m in metas {
            let profile = self.routing_profile_by_id(&m.id);
            let referenced_outbounds = profile.as_ref().ok().map(profile_outbounds);
            let doc = profile.unwrap_or_else(|_| RoutingProfile::default_profile());
            out.push(RoutingProfileSummary {
                active: m.id == active_id,
                mode: doc.mode.clone(),
                custom_rule_count: doc.custom_rules.len(),
                referenced_outbounds,
                fake_ip: doc.fake_ip,
                kill_switch: doc.kill_switch_enabled(),
                bypass_cn: doc.bypass_cn,
                block_ads: doc.block_ads,
                meta: m,
            });
        }
        Ok((out, active_id))
    }

    pub fn deleted_builtin_ruleset_ids(&self) -> HashSet<String> {
        let list: Vec<String> = self
            .store
            .get_setting(DELETED_BUILTIN_RULESETS_KEY)
            .ok()
            .flatten()
            .unwrap_or_default();
        list.into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn set_deleted_builtin_ruleset_ids(&self, ids: &HashSet<String>) -> Result<(), String> {
        let list: Vec<String> = ids.iter().cloned().collect();
        self.store
            .put_setting(DELETED_BUILTIN_RULESETS_KEY, &list)
            .map_err(|e| e.to_string())
    }

    pub fn effective_rule_sets(&self) -> Result<Vec<RuleSetSpec>, String> {
        let deleted = self.deleted_builtin_ruleset_ids();
        let rs_dir = self.rule_set_dir();
        let builtins = builtin_rule_sets(Some(&rs_dir));
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut out = Vec::with_capacity(builtins.len());
        for mut spec in builtins {
            if deleted.contains(&spec.id) {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&spec.local_path) {
                if !meta.is_dir() && meta.len() > 0 {
                    spec.synced = true;
                    spec.size_bytes = meta.len() as i64;
                }
            }
            by_id.insert(spec.id.clone(), out.len());
            out.push(spec);
        }

        let stored = self.store.list_rule_sets().map_err(|e| e.to_string())?;
        for mut r in stored {
            if deleted.contains(&r.id) {
                continue;
            }
            let migrated = migrate_builtin_ruleset_url(&r.id, &r.url);
            if migrated != r.url {
                r.url = migrated;
                let _ = self.store.save_rule_set(r.clone());
            }
            let mut spec = RuleSetSpec {
                id: r.id,
                tag: r.tag,
                format: r.format,
                source_type: r.source_type,
                url: r.url,
                local_path: r.local_path,
                update_interval: r.update_interval,
                enabled: r.enabled,
                synced: false,
                size_bytes: r.size_bytes,
                last_synced_at: r.last_synced_at,
            };
            if spec.local_path.is_empty() && spec.source_type == "remote" {
                spec.local_path = rs_dir
                    .join(format!("{}.srs", spec.tag))
                    .to_string_lossy()
                    .into_owned();
            }
            if !spec.local_path.is_empty() {
                match sanitize_ruleset_path(&rs_dir, &spec.tag, &spec.local_path) {
                    Ok(safe) => {
                        spec.local_path = safe;
                        if let Ok(meta) = std::fs::metadata(&spec.local_path) {
                            if !meta.is_dir() && meta.len() > 0 {
                                spec.synced = true;
                                spec.size_bytes = meta.len() as i64;
                            }
                        }
                    }
                    Err(_) => {
                        spec.local_path.clear();
                        spec.synced = false;
                        spec.enabled = false;
                    }
                }
            }
            if let Some(&idx) = by_id.get(&spec.id) {
                out[idx] = spec;
            } else {
                by_id.insert(spec.id.clone(), out.len());
                out.push(spec);
            }
        }
        Ok(out)
    }

    pub fn preferences(&self) -> Result<Preferences, String> {
        if let Some(p) = self
            .store
            .get_setting::<Preferences>("app.preferences")
            .map_err(|e| e.to_string())?
        {
            return Ok(p);
        }
        let mut p = Preferences {
            mode: "rule".into(),
            log_level: "warning".into(),
            rules: Vec::new(),
            dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            domain_strategy: "IPIfNonMatch".into(),
        };
        if let Ok(profile) = self.routing_profile() {
            if matches!(profile.mode.as_str(), "global" | "direct" | "rule") {
                p.mode = profile.mode;
            }
            if !profile.log_level.is_empty() {
                p.log_level = profile.log_level;
            }
        }
        Ok(p)
    }

    pub async fn sync_rule_sets_internal(
        &self,
        want_ids: &HashSet<String>,
    ) -> Result<(Vec<RuleSetSpec>, HashMap<String, String>, usize, bool), String> {
        let _sync_guard = self.rule_set_sync_mu.lock().await;
        let specs = self.effective_rule_sets()?;
        let allow_lan = self.allow_lan_subscription_fetch();
        let orch_st = self.ensure_orchestrator().status();
        let proxy_client = if orch_st.running && orch_st.mixed_port > 0 {
            self.safe_proxy_http_client(Duration::from_secs(15), orch_st.mixed_port)
                .ok()
        } else {
            None
        };
        let direct_client = self.safe_http_client(Duration::from_secs(15))?;

        let rs_dir = self.rule_set_dir();
        let mut results = Vec::with_capacity(specs.len());
        let mut errs: HashMap<String, String> = HashMap::new();
        let mut synced_count = 0usize;

        for mut spec in specs {
            if !spec.enabled && !want_ids.contains(&spec.id) {
                results.push(spec);
                continue;
            }
            if !want_ids.is_empty() && !want_ids.contains(&spec.id) {
                results.push(spec);
                continue;
            }
            if spec.source_type != "remote" {
                results.push(spec);
                continue;
            }
            let clean_url = match validate_ruleset_url(&spec.url) {
                Ok(u) => u,
                Err(e) => {
                    errs.insert(spec.id.clone(), e);
                    results.push(spec);
                    continue;
                }
            };
            let clean_path = match sanitize_ruleset_path(&rs_dir, &spec.tag, &spec.local_path) {
                Ok(p) => p,
                Err(e) => {
                    errs.insert(spec.id.clone(), e);
                    results.push(spec);
                    continue;
                }
            };
            spec.url = clean_url.clone();
            spec.local_path = clean_path;

            if let Err(e) = validate_fetch_target_url_with_options(
                &clean_url,
                allow_lan,
                proxy_client.is_some(),
            )
            .await
            {
                errs.insert(spec.id.clone(), e.to_string());
                results.push(spec);
                continue;
            }

            let mut attempts: Vec<(&reqwest::Client, String, bool)> = Vec::new();
            if let Some(ref pc) = proxy_client {
                attempts.push((pc, clean_url.clone(), true));
            }
            if validate_fetch_target_url_with_options(&clean_url, allow_lan, false)
                .await
                .is_ok()
            {
                attempts.push((&direct_client, clean_url.clone(), false));
            }
            for mirror in mirror_urls(&clean_url) {
                if validate_fetch_target_url_with_options(
                    &mirror,
                    allow_lan,
                    proxy_client.is_some(),
                )
                .await
                .is_err()
                {
                    continue;
                }
                if validate_fetch_target_url_with_options(&mirror, allow_lan, false)
                    .await
                    .is_ok()
                {
                    attempts.push((&direct_client, mirror.clone(), false));
                }
                if let Some(ref pc) = proxy_client {
                    attempts.push((pc, mirror, true));
                }
            }

            let mut synced_ok: Option<RuleSetSpec> = None;
            let mut last_err = String::from("no reachable rule-set URL");
            for (client, url, via_proxy) in attempts {
                let mut try_spec = spec.clone();
                try_spec.url = url;
                match crate::ruleset::sync_rule_set_with_policy(
                    client, try_spec, via_proxy, allow_lan,
                )
                .await
                {
                    Ok(mut synced) => {
                        synced.url = clean_url.clone();
                        synced_ok = Some(synced);
                        break;
                    }
                    Err(e) => {
                        if is_ssrf_error_msg(&e) {
                            last_err = e;
                            break;
                        }
                        last_err = e;
                    }
                }
            }

            match synced_ok {
                Some(synced) => {
                    synced_count += 1;
                    let _ = self.store.save_rule_set(RuleSetRecord {
                        id: synced.id.clone(),
                        tag: synced.tag.clone(),
                        format: synced.format.clone(),
                        source_type: synced.source_type.clone(),
                        url: synced.url.clone(),
                        local_path: synced.local_path.clone(),
                        update_interval: synced.update_interval.clone(),
                        enabled: synced.enabled,
                        last_synced_at: synced.last_synced_at.clone(),
                        size_bytes: synced.size_bytes,
                    });
                    results.push(synced);
                }
                None => {
                    errs.insert(spec.id.clone(), last_err);
                    results.push(spec);
                }
            }
        }

        let mut reloaded = false;
        if synced_count > 0 {
            let _op = self.op_mu.lock().await;
            if self.ensure_orchestrator().status().running {
                let rs = self.runtime_state();
                match self
                    .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                    .await
                {
                    Ok(_) => reloaded = true,
                    Err(e) => {
                        self.ensure_orchestrator().append_log(
                            "system",
                            "warn",
                            &format!("规则集同步后热重载失败: {}", e.message),
                        );
                    }
                }
            }
        }
        Ok((results, errs, synced_count, reloaded))
    }

    pub fn maybe_auto_sync_rule_sets_async(self: &Arc<Self>) {
        if self
            .auto_synced_rule_sets
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        let Ok(specs) = self.effective_rule_sets() else {
            return;
        };
        let missing: HashSet<String> = specs
            .into_iter()
            .filter(|s| s.enabled && s.source_type == "remote" && !s.synced)
            .map(|s| s.id)
            .collect();
        if missing.is_empty() {
            return;
        }
        let s = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            match tokio::time::timeout(Duration::from_secs(45), s.sync_rule_sets_internal(&missing))
                .await
            {
                Ok(Ok((_, errs, synced_count, reloaded))) => {
                    if synced_count > 0 {
                        s.ensure_orchestrator().append_log(
                            "system",
                            "info",
                            &format!("首次连接已自动同步 {synced_count} 个 .srs 规则集 (热重载={reloaded})"),
                        );
                    } else if !errs.is_empty() {
                        s.ensure_orchestrator().append_log(
                            "system",
                            "warn",
                            &format!(
                                "后台自动同步 .srs 未完成 ({} 项失败)，可在路由页手动同步",
                                errs.len()
                            ),
                        );
                    }
                }
                Ok(Err(e)) => {
                    s.ensure_orchestrator().append_log(
                        "system",
                        "warn",
                        &format!("首次连接后台自动同步 .srs 规则集失败: {e}"),
                    );
                }
                Err(_) => {}
            }
        });
    }

    pub fn sync_missing_ruleset_by_tag_async(self: &Arc<Self>, tag: &str) {
        let tag = tag.trim();
        if tag.is_empty() {
            return;
        }
        let Ok(specs) = self.effective_rule_sets() else {
            return;
        };
        let missing: HashSet<String> = specs
            .into_iter()
            .filter(|s| s.tag == tag && s.enabled && s.source_type == "remote" && !s.synced)
            .map(|s| s.id)
            .collect();
        if missing.is_empty() {
            return;
        }
        let s = Arc::clone(self);
        let tag_owned = tag.to_string();
        tokio::spawn(async move {
            if let Ok(Ok((_, _, synced_count, reloaded))) =
                tokio::time::timeout(Duration::from_secs(30), s.sync_rule_sets_internal(&missing))
                    .await
            {
                if synced_count > 0 {
                    s.ensure_orchestrator().append_log(
                        "system",
                        "info",
                        &format!("黑名单模式已自动同步规则集 {tag_owned} (热重载={reloaded})"),
                    );
                }
            }
        });
    }

    pub async fn maintain_rule_sets(&self) {
        {
            let mut st = self.state_mu.write().unwrap();
            if let Some(last) = st.last_ruleset_check {
                if last.elapsed() < Duration::from_secs(600) {
                    return;
                }
            }
            st.last_ruleset_check = Some(Instant::now());
        }
        let Ok(specs) = self.effective_rule_sets() else {
            return;
        };
        let now = Utc::now();
        let running = self.ensure_orchestrator().status().running;
        let mut due_ids = HashSet::new();
        for spec in specs {
            if !spec.enabled || spec.source_type != "remote" {
                continue;
            }
            let interval = parse_ruleset_update_interval(&spec.update_interval);
            if !spec.synced || spec.last_synced_at.trim().is_empty() {
                if running {
                    due_ids.insert(spec.id);
                }
                continue;
            }
            let due = match chrono::DateTime::parse_from_rfc3339(&spec.last_synced_at) {
                Ok(ts) => {
                    let elapsed = now.signed_duration_since(ts.with_timezone(&Utc));
                    elapsed.num_seconds() >= interval.as_secs() as i64
                }
                Err(_) => true,
            };
            if due {
                due_ids.insert(spec.id);
            }
        }
        if due_ids.is_empty() {
            return;
        }
        if let Ok(Ok((_, _, synced_count, reloaded))) = tokio::time::timeout(
            Duration::from_secs(45),
            self.sync_rule_sets_internal(&due_ids),
        )
        .await
        {
            if synced_count > 0 {
                self.ensure_orchestrator().append_log(
                    "system",
                    "info",
                    &format!("后台定时更新了 {synced_count} 个 .srs 规则集 (热重载={reloaded})"),
                );
            }
        }
    }

    pub fn is_fake_ip_addr_runtime(&self, ip: IpAddr) -> bool {
        if let Ok(p) = self.routing_profile() {
            match ip {
                IpAddr::V4(v4) => {
                    return p
                        .fake_ip_v4_range
                        .trim()
                        .parse::<Ipv4Net>()
                        .map(|n| n.contains(&v4))
                        .unwrap_or(false);
                }
                IpAddr::V6(v6) => {
                    return p
                        .fake_ip_v6_range
                        .trim()
                        .parse::<Ipv6Net>()
                        .map(|n| n.contains(&v6))
                        .unwrap_or(false);
                }
            }
        }
        super::ssrf::is_fake_ip_default(ip)
    }

    pub async fn resolve_proxy_node_domain_ips(
        &self,
        nodes: &[Node],
        local_dns: &str,
        force_refresh: bool,
    ) -> HashMap<String, Vec<String>> {
        if nodes.is_empty() {
            return HashMap::new();
        }
        let ttl = Duration::from_secs(30 * 60);
        let now = Instant::now();
        let mut domain_to_node_ids: HashMap<String, Vec<String>> = HashMap::new();
        for n in nodes {
            if n.id.is_empty() {
                continue;
            }
            let host = n
                .address
                .trim()
                .to_ascii_lowercase()
                .trim_end_matches('.')
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                continue;
            }
            domain_to_node_ids
                .entry(host)
                .or_default()
                .push(n.id.clone());
        }
        if domain_to_node_ids.is_empty() {
            return HashMap::new();
        }

        let mut resolved_by_domain: HashMap<String, Vec<String>> = HashMap::new();
        let mut need_lookup = Vec::new();
        {
            let cache = self.node_ip_cache_mu.read().unwrap();
            for dom in domain_to_node_ids.keys() {
                if !force_refresh {
                    if let Some(entry) = cache.entries.get(dom) {
                        if now.saturating_duration_since(entry.updated_at) < ttl {
                            if !entry.ips.is_empty() {
                                resolved_by_domain.insert(dom.clone(), entry.ips.clone());
                            }
                            continue;
                        }
                    }
                }
                need_lookup.push(dom.clone());
            }
        }

        if !need_lookup.is_empty() {
            let sem = Arc::new(Semaphore::new(8));
            let mut tasks = Vec::with_capacity(need_lookup.len());
            for dom in &need_lookup {
                let dom_clone = dom.clone();
                let dns_spec = local_dns.to_string();
                let sem_clone = Arc::clone(&sem);
                let allow_lan = self.allow_lan_subscription_fetch();
                tasks.push(tokio::spawn(async move {
                    let _permit = sem_clone.acquire_owned().await.ok()?;
                    let addrs = tokio::time::timeout(
                        Duration::from_millis(2200),
                        super::tools::lookup_proxy_bypass_host(&dns_spec, &dom_clone, allow_lan),
                    )
                    .await
                    .ok()?;
                    Some((dom_clone, addrs))
                }));
            }
            // Hoist FakeIP CIDR parsing out of the per-node/per-IP resolution loop.
            let fake_ip_nets: Option<(Option<Ipv4Net>, Option<Ipv6Net>)> =
                self.routing_profile().ok().map(|p| {
                    (
                        p.fake_ip_v4_range.trim().parse::<Ipv4Net>().ok(),
                        p.fake_ip_v6_range.trim().parse::<Ipv6Net>().ok(),
                    )
                });
            let is_fake_ip = |ip: IpAddr| -> bool {
                if let Some((v4_net, v6_net)) = fake_ip_nets {
                    match ip {
                        IpAddr::V4(v4) => v4_net.is_some_and(|n| n.contains(&v4)),
                        IpAddr::V6(v6) => v6_net.is_some_and(|n| n.contains(&v6)),
                    }
                } else {
                    super::ssrf::is_fake_ip_default(ip)
                }
            };
            for t in tasks {
                if let Ok(Some((dom, addrs))) = t.await {
                    let mut seen = HashSet::new();
                    let mut ips = Vec::new();
                    for ip in addrs {
                        let ip = match ip {
                            IpAddr::V6(v6) => v6
                                .to_ipv4_mapped()
                                .map(IpAddr::V4)
                                .unwrap_or(IpAddr::V6(v6)),
                            v4 => v4,
                        };
                        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                            continue;
                        }
                        if let IpAddr::V4(v4) = ip {
                            if v4.is_link_local() {
                                continue;
                            }
                        }
                        if let IpAddr::V6(v6) = ip {
                            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                                continue;
                            }
                        }
                        if is_fake_ip(ip) {
                            continue;
                        }
                        let s = ip.to_string();
                        if seen.insert(s.clone()) {
                            ips.push(s);
                        }
                    }
                    ips.sort();
                    if !ips.is_empty() {
                        resolved_by_domain.insert(dom, ips);
                    }
                }
            }

            let mut cache = self.node_ip_cache_mu.write().unwrap();
            for dom in &need_lookup {
                let fresh = resolved_by_domain.get(dom).cloned().unwrap_or_default();
                let prev = cache.entries.get(dom);
                if !fresh.is_empty() {
                    let merged = merge_observed_node_ips(prev, &fresh, now);
                    resolved_by_domain.insert(dom.clone(), merged.ips.clone());
                    cache.entries.insert(dom.clone(), merged);
                } else if let Some(p) = prev {
                    if !p.ips.is_empty() {
                        resolved_by_domain.insert(dom.clone(), p.ips.clone());
                    }
                }
            }
            const MAX_NODE_IP_CACHE_ENTRIES: usize = 512;
            if cache.entries.len() > MAX_NODE_IP_CACHE_ENTRIES {
                let max_age = Duration::from_secs(6 * 3600);
                cache
                    .entries
                    .retain(|_, v| now.saturating_duration_since(v.updated_at) <= max_age);
                while cache.entries.len() > MAX_NODE_IP_CACHE_ENTRIES {
                    let oldest = cache
                        .entries
                        .iter()
                        .min_by_key(|(_, v)| v.updated_at)
                        .map(|(k, _)| k.clone());
                    let Some(k) = oldest else {
                        break;
                    };
                    cache.entries.remove(&k);
                }
            }
        }

        let mut out = HashMap::new();
        for (dom, ids) in domain_to_node_ids {
            if let Some(ips) = resolved_by_domain.get(&dom) {
                if !ips.is_empty() {
                    for id in ids {
                        out.insert(id, ips.clone());
                    }
                }
            }
        }
        out
    }

    pub fn record_compiled_proxy_node_ips(&self, resolved: &HashMap<String, Vec<String>>) {
        let mut snap = HashMap::with_capacity(resolved.len());
        for (id, ips) in resolved {
            if !ips.is_empty() {
                snap.insert(id.clone(), ips.iter().cloned().collect());
            }
        }
        let mut cache = self.node_ip_cache_mu.write().unwrap();
        cache.compiled_node_ips = snap;
        cache.last_refresh = Some(Instant::now());
    }

    pub async fn maintain_proxy_node_bypass_ips(&self) {
        if !self.ensure_orchestrator().status().running {
            return;
        }
        let Ok(profile) = self.routing_profile() else {
            return;
        };
        if !profile.bypass_proxy_nodes || profile.mode == "direct" {
            return;
        }
        let refresh_interval = if self.is_openwrt_router_mode() {
            Duration::from_secs(60 * 60)
        } else {
            Duration::from_secs(30 * 60)
        };
        let compiled_snap = {
            let mut cache = self.node_ip_cache_mu.write().unwrap();
            if let Some(last) = cache.last_refresh {
                if last.elapsed() < refresh_interval {
                    return;
                }
            }
            cache.last_refresh = Some(Instant::now());
            cache.compiled_node_ips.clone()
        };
        let nodes = self.store.list_nodes();
        let after = self
            .resolve_proxy_node_domain_ips(&nodes, &profile.local_dns, true)
            .await;
        if !profile.bypass_proxy_nodes_auto_reload {
            return;
        }
        if compiled_snap.is_empty() {
            self.record_compiled_proxy_node_ips(&after);
            return;
        }
        if !should_reload_for_proxy_node_bypass_change(&compiled_snap, &after, &nodes) {
            return;
        }
        let Ok(_op) = self.op_mu.try_lock() else {
            return;
        };
        if self.ensure_orchestrator().status().running {
            let rs = self.runtime_state();
            let _ = self
                .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await;
        }
    }
}

pub async fn handle_get_routing(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<RoutingProfile>, ApiError> {
    let profile = s.routing_profile().map_err(ApiError::internal)?;
    Ok(Json(profile))
}

pub async fn handle_put_routing(
    State(s): State<Arc<ApiServer>>,
    Json(profile): Json<RoutingProfile>,
) -> Result<Json<RoutingProfile>, ApiError> {
    if !matches!(profile.mode.trim(), "" | "rule" | "global" | "direct") {
        return Err(ApiError::bad_request(
            "routing mode must be rule, global, or direct",
        ));
    }
    let strat = profile.rule_strategy.trim().to_ascii_lowercase();
    if !matches!(strat.as_str(), "" | "whitelist" | "blacklist" | "custom") {
        return Err(ApiError::bad_request(
            "rule_strategy must be whitelist, blacklist, or custom",
        ));
    }
    let bl = profile.blacklist_rule_set.trim().to_ascii_lowercase();
    if !matches!(bl.as_str(), "" | "not_cn" | "gfw") {
        return Err(ApiError::bad_request(
            "blacklist_rule_set must be not_cn or gfw",
        ));
    }
    let cf = profile.custom_final_outbound.trim().to_ascii_lowercase();
    if !matches!(cf.as_str(), "" | "direct" | "proxy") {
        return Err(ApiError::bad_request(
            "custom_final_outbound must be direct or proxy",
        ));
    }
    let op = profile.outage_policy.trim().to_ascii_lowercase();
    if !matches!(
        op.as_str(),
        "" | "kill_switch" | "keep_retrying" | "direct_fallback"
    ) {
        return Err(ApiError::bad_request(
            "outage_policy must be kill_switch, keep_retrying, or direct_fallback",
        ));
    }
    if !matches!(
        profile.per_app_mode.as_str(),
        "" | "all" | "whitelist" | "blacklist"
    ) {
        return Err(ApiError::bad_request(
            "per_app_mode must be all, whitelist, or blacklist",
        ));
    }

    let _op_guard = s.op_mu.lock().await;
    let prev = s
        .routing_profile()
        .unwrap_or_else(|_| RoutingProfile::default_profile());
    s.save_routing_profile(profile)
        .map_err(ApiError::internal)?;
    let saved = s.routing_profile().map_err(ApiError::internal)?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            let _ = s.save_routing_profile(prev);
            return Err(err);
        } else if prev.ipv6_enabled() != saved.ipv6_enabled() {
            s.resync_transparent_firewall_on_routing_change().await;
        }
    }
    if saved.effective_outage_policy() != "kill_switch" || saved.mode == "direct" {
        let (tripped, _, intended) = s.kill_switch_snapshot();
        if tripped {
            let orch = s.ensure_orchestrator();
            if orch.status().running {
                let proxy_ok = if !intended.is_empty() {
                    orch.hot_switch("proxy", &intended).await.is_ok()
                } else {
                    true
                };
                let lb_ok = orch.restore_all_lb_shards().await.is_ok();
                if proxy_ok && lb_ok {
                    s.clear_kill_switch();
                } else {
                    s.schedule_short_outage_retry(Duration::from_secs(5));
                }
            } else {
                s.clear_kill_switch();
            }
        }
    }
    drop(_op_guard);

    if saved.mode == "rule" && saved.effective_rule_strategy() == "blacklist" {
        s.sync_missing_ruleset_by_tag_async(saved.effective_blacklist_ruleset_tag());
    }
    Ok(Json(saved))
}

pub async fn handle_routing_simulate(
    State(s): State<Arc<ApiServer>>,
    Json(input): Json<SimulationInput>,
) -> Result<Json<SimulationResult>, ApiError> {
    let profile = s.routing_profile().map_err(ApiError::internal)?;
    let mut bypass_targets = Vec::new();
    if profile.bypass_proxy_nodes {
        let nodes = s.store.list_nodes();
        let resolved = s
            .resolve_proxy_node_domain_ips(&nodes, &profile.local_dns, false)
            .await;
        bypass_targets = build_proxy_node_bypass_targets(&nodes, &resolved);
    }

    let mut sim_profile = profile.clone();
    let mut matched_listener = None;
    if let Some(lis_id) = input.inbound.trim().strip_prefix("in-") {
        if let Some(lis) = s.store.get_listener(lis_id) {
            if lis.enabled {
                if let Some(ref pol) = lis.routing_policy {
                    if pol.is_active() {
                        match pol.mode.as_str() {
                            "direct" => sim_profile.mode = "direct".into(),
                            "global" => {
                                sim_profile.mode = "global".into();
                                sim_profile.bypass_lan = pol.bypass_lan_enabled();
                            }
                            "rule" => {
                                sim_profile.mode = "rule".into();
                                sim_profile.rule_strategy =
                                    pol.effective_rule_strategy().to_string();
                                sim_profile.blacklist_rule_set = pol.blacklist_rule_set.clone();
                                sim_profile.custom_final_outbound =
                                    pol.effective_custom_final_outbound().to_string();
                                sim_profile.bypass_lan = pol.bypass_lan_enabled();
                                sim_profile.block_ads = pol.block_ads;
                                match pol.effective_custom_rules_mode() {
                                    "inherit" => {}
                                    "append" => {
                                        let mut combined = pol.custom_rules.clone();
                                        if profile.custom_rules_enabled_or_default() {
                                            combined.extend(profile.custom_rules.clone());
                                        }
                                        sim_profile.custom_rules = combined;
                                        sim_profile.custom_rules_enabled = Some(true);
                                    }
                                    "override" => {
                                        sim_profile.custom_rules = pol.custom_rules.clone();
                                        sim_profile.custom_rules_enabled = Some(true);
                                    }
                                    "off" => {
                                        sim_profile.custom_rules.clear();
                                        sim_profile.custom_rules_enabled = Some(false);
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                        sim_profile.normalize();
                    }
                }
                matched_listener = Some(lis);
            }
        }
    }

    let mut res = simulate_with_bypass_targets(&sim_profile, &input, &bypass_targets);
    if let Some(ref lis) = matched_listener {
        let pol_active = lis
            .routing_policy
            .as_ref()
            .map(|p| p.is_active())
            .unwrap_or(false);
        if !pol_active {
            if lis.target_outbound.trim().eq_ignore_ascii_case("direct") {
                res = SimulationResult {
                    action: "route".into(),
                    outbound: "direct".into(),
                    matched_rule: format!("listener:{} (direct)", lis.name),
                };
            } else if !lis.target_group_id.trim().is_empty() {
                res = SimulationResult {
                    action: "route".into(),
                    outbound: lis.target_group_id.clone(),
                    matched_rule: format!("listener:{} (group)", lis.name),
                };
            } else if let Some(first) = lis.node_ids.first() {
                res = SimulationResult {
                    action: "route".into(),
                    outbound: first.clone(),
                    matched_rule: format!("listener:{} (node)", lis.name),
                };
            }
        } else if res.action == "route" && res.outbound == "proxy" {
            if lis.target_outbound.trim().eq_ignore_ascii_case("direct") {
                res.outbound = "direct".into();
            } else if !lis.target_group_id.trim().is_empty() {
                res.outbound = lis.target_group_id.clone();
            } else if lis.node_ids.len() == 1 {
                res.outbound = lis.node_ids[0].clone();
            }
            res.matched_rule = format!("listener:{} · {}", lis.name, res.matched_rule);
        } else {
            res.matched_rule = format!("listener:{} · {}", lis.name, res.matched_rule);
        }
    }

    if !input.domain.trim().is_empty() && res.action == "route" && res.outbound != "direct" {
        if let Ok(groups) = s.store.list_groups() {
            let mut target_group_id = res.outbound.clone();
            if target_group_id == "proxy" {
                target_group_id = s.runtime_state().active_group_id;
            }
            for g in groups {
                if g.id == target_group_id && canonical_group_strategy(&g.strategy) == "loadbalance"
                {
                    let mut healthy: Vec<String> = g
                        .node_ids
                        .iter()
                        .filter(|nid| {
                            s.store
                                .get_node(nid)
                                .map(|n| n.latency >= 0)
                                .unwrap_or(false)
                        })
                        .cloned()
                        .collect();
                    if healthy.is_empty() {
                        healthy = g.node_ids.clone();
                    }
                    let core_meta = super::capabilities::detect_core_meta(&s.singbox_binary());
                    if group_uses_any_native_load_balance(
                        &g,
                        core_meta.has_load_balance,
                        core_meta.has_load_balance_v2,
                    ) {
                        let mode_name = effective_group_load_balance_mode(&g.load_balance_mode);
                        let cap_setting =
                            normalize_group_load_balance_shards(g.load_balance_shards);
                        let active_cap = if cap_setting > 0 {
                            healthy.len().min(cap_setting as usize)
                        } else {
                            healthy.len()
                        };
                        let pool_label = if active_cap < healthy.len() {
                            format!("{active_cap}/{} nodes", healthy.len())
                        } else {
                            format!("{active_cap} nodes")
                        };
                        if is_load_balance_affinity_domain(&input.domain) {
                            res.matched_rule = format!(
                                "{} -> load-balance ({mode_name}, affinity, {pool_label})",
                                res.matched_rule
                            );
                        } else {
                            res.matched_rule = format!(
                                "{} -> load-balance ({mode_name}, {pool_label})",
                                res.matched_rule
                            );
                        }
                        break;
                    }
                    let limit = effective_load_balance_shards(&g) as usize;
                    if healthy.len() > limit {
                        healthy.truncate(limit);
                    }
                    if is_load_balance_affinity_domain(&input.domain) {
                        res.matched_rule = format!("{} -> affinity ({})", res.matched_rule, g.name);
                        break;
                    }
                    let idx = domain_hash_shard_index(&input.domain, healthy.len());
                    if idx >= 0 && (idx as usize) < healthy.len() {
                        let chosen = &healthy[idx as usize];
                        let label = s
                            .store
                            .get_node(chosen)
                            .map(|n| {
                                if !n.user_alias.trim().is_empty() {
                                    n.user_alias
                                } else {
                                    n.name
                                }
                            })
                            .unwrap_or_else(|| chosen.clone());
                        res.matched_rule =
                            format!("{} -> shard#{} ({label})", res.matched_rule, idx + 1);
                    }
                    break;
                }
            }
        }
    }
    Ok(Json(res))
}

pub async fn handle_get_profiles(State(s): State<Arc<ApiServer>>) -> Result<Json<Value>, ApiError> {
    let (profiles, active_id) = s.profile_summaries().map_err(ApiError::internal)?;
    Ok(Json(json!({
        "active_id": active_id,
        "profiles": profiles,
    })))
}

#[derive(Deserialize)]
pub struct CreateProfileReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    clone_from_id: String,
    #[serde(default)]
    template: String,
    #[serde(default)]
    preferred_node_id: String,
    #[serde(default)]
    preferred_group_id: String,
    #[serde(default)]
    tailscale_enabled: Option<bool>,
}

pub async fn handle_post_profiles(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<CreateProfileReq>,
) -> Result<Json<Value>, ApiError> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("profile name is required"));
    }
    let _op = s.op_mu.lock().await;
    let mut metas = s.list_profile_metas().map_err(ApiError::internal)?;
    if metas
        .iter()
        .any(|m| m.name.trim().eq_ignore_ascii_case(&name))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "profile name already exists",
        ));
    }
    let clone_id = if req.clone_from_id.trim().is_empty() {
        s.active_routing_profile_id()
    } else {
        req.clone_from_id.trim().to_string()
    };
    let base_doc = s
        .routing_profile_by_id(&clone_id)
        .unwrap_or_else(|_| RoutingProfile::default_profile());
    let doc = build_template_routing_profile(&req.template, &base_doc, s.is_android_power_mode());
    let now = Utc::now().to_rfc3339();
    let new_id = new_random_id("prof-");
    let meta = RoutingProfileMeta {
        id: new_id.clone(),
        name,
        preferred_node_id: req.preferred_node_id.trim().to_string(),
        preferred_group_id: req.preferred_group_id.trim().to_string(),
        tailscale_enabled: req.tailscale_enabled,
        created_at: now.clone(),
        updated_at: now,
    };
    s.save_routing_profile_by_id(&new_id, doc)
        .map_err(ApiError::internal)?;
    metas.push(meta);
    s.save_profile_metas(&metas).map_err(ApiError::internal)?;
    let (profiles, active_id) = s.profile_summaries().map_err(ApiError::internal)?;
    Ok(Json(json!({
        "created_id": new_id,
        "active_id": active_id,
        "profiles": profiles,
    })))
}

#[derive(Deserialize)]
pub struct UpdateProfileReq {
    name: Option<String>,
    preferred_node_id: Option<String>,
    preferred_group_id: Option<String>,
    tailscale_enabled: Option<bool>,
    #[serde(default)]
    clear_tailscale_enabled: bool,
}

pub async fn handle_put_profile(
    State(s): State<Arc<ApiServer>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdateProfileReq>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("profile id is required"));
    }
    let _op = s.op_mu.lock().await;
    let mut metas = s.list_profile_metas().map_err(ApiError::internal)?;
    let Some(idx) = metas.iter().position(|m| m.id == id) else {
        return Err(ApiError::not_found("profile not found"));
    };
    if let Some(raw_name) = req.name {
        let new_name = raw_name.trim().to_string();
        if new_name.is_empty() {
            return Err(ApiError::bad_request("profile name cannot be empty"));
        }
        if metas
            .iter()
            .enumerate()
            .any(|(i, m)| i != idx && m.name.trim().eq_ignore_ascii_case(&new_name))
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "profile name already exists",
            ));
        }
        metas[idx].name = new_name;
    }
    if let Some(nid) = req.preferred_node_id {
        metas[idx].preferred_node_id = nid.trim().to_string();
        if !metas[idx].preferred_node_id.is_empty() {
            metas[idx].preferred_group_id.clear();
        }
    }
    if let Some(gid) = req.preferred_group_id {
        metas[idx].preferred_group_id = gid.trim().to_string();
        if !metas[idx].preferred_group_id.is_empty() {
            metas[idx].preferred_node_id.clear();
        }
    }
    if req.clear_tailscale_enabled {
        metas[idx].tailscale_enabled = None;
    } else if let Some(v) = req.tailscale_enabled {
        metas[idx].tailscale_enabled = Some(v);
    }
    metas[idx].updated_at = Utc::now().to_rfc3339();
    s.save_profile_metas(&metas).map_err(ApiError::internal)?;
    let (profiles, active_id) = s.profile_summaries().map_err(ApiError::internal)?;
    Ok(Json(json!({
        "active_id": active_id,
        "profiles": profiles,
    })))
}

pub async fn handle_delete_profile(
    State(s): State<Arc<ApiServer>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("profile id is required"));
    }
    let _op = s.op_mu.lock().await;
    let mut metas = s.list_profile_metas().map_err(ApiError::internal)?;
    if metas.len() <= 1 {
        return Err(ApiError::bad_request(
            "cannot delete the last remaining routing profile",
        ));
    }
    let Some(idx) = metas.iter().position(|m| m.id == id) else {
        return Err(ApiError::not_found("profile not found"));
    };
    metas.remove(idx);
    s.save_profile_metas(&metas).map_err(ApiError::internal)?;
    let _ = s.store.delete_routing_profile(id);

    let mut switched = false;
    if s.active_routing_profile_id() == id {
        let prev_ipv6 = s
            .routing_profile()
            .map(|p| p.ipv6_enabled())
            .unwrap_or(false);
        let fallback_id = metas[0].id.clone();
        s.set_active_routing_profile_id(&fallback_id);
        let _ = self_store_put_active(&s, &fallback_id);
        let next_doc = s.routing_profile().ok();
        if let Some(ref doc) = next_doc {
            s.set_cached_routing_mode(&doc.mode);
        }
        switched = true;
        if s.ensure_orchestrator().status().running {
            let rs = s.runtime_state();
            if s.reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
                .await
                .is_ok()
            {
                if let Some(ref doc) = next_doc {
                    if prev_ipv6 != doc.ipv6_enabled() {
                        s.resync_transparent_firewall_on_routing_change().await;
                    }
                }
            }
        }
        if let Some(ref doc) = next_doc {
            if doc.effective_outage_policy() != "kill_switch" || doc.mode == "direct" {
                let (tripped, _, intended) = s.kill_switch_snapshot();
                if tripped {
                    let orch = s.ensure_orchestrator();
                    if orch.status().running {
                        let proxy_ok = if !intended.is_empty() {
                            orch.hot_switch("proxy", &intended).await.is_ok()
                        } else {
                            true
                        };
                        let lb_ok = orch.restore_all_lb_shards().await.is_ok();
                        if proxy_ok && lb_ok {
                            s.clear_kill_switch();
                        } else {
                            s.schedule_short_outage_retry(Duration::from_secs(5));
                        }
                    } else {
                        s.clear_kill_switch();
                    }
                }
            }
        }
    }
    let (profiles, active_id) = s.profile_summaries().map_err(ApiError::internal)?;
    Ok(Json(json!({
        "active_id": active_id,
        "switched": switched,
        "profiles": profiles,
    })))
}

fn self_store_put_active(s: &ApiServer, id: &str) -> Result<(), StorageError> {
    s.store.put_setting(ACTIVE_PROFILE_SETTING_KEY, &id)
}

pub async fn handle_activate_profile(
    State(s): State<Arc<ApiServer>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("profile id is required"));
    }
    let _op = s.op_mu.lock().await;
    let metas = s.list_profile_metas().map_err(ApiError::internal)?;
    let Some(target) = metas.into_iter().find(|m| m.id == id) else {
        return Err(ApiError::not_found("profile not found"));
    };

    let prev_profile_id = s.active_routing_profile_id();
    let prev_ipv6 = s
        .routing_profile()
        .map(|p| p.ipv6_enabled())
        .unwrap_or(false);
    let prev_state = s.runtime_state();
    let prev_ts = s.tailscale_config(true).ok();

    s.set_active_routing_profile_id(id);
    if let Err(e) = s.store.put_setting(ACTIVE_PROFILE_SETTING_KEY, &id) {
        s.set_active_routing_profile_id(&prev_profile_id);
        return Err(ApiError::internal(e.to_string()));
    }
    let routing = match s.routing_profile() {
        Ok(r) => r,
        Err(e) => {
            s.set_active_routing_profile_id(&prev_profile_id);
            let _ = s
                .store
                .put_setting(ACTIVE_PROFILE_SETTING_KEY, &prev_profile_id);
            return Err(ApiError::internal(e));
        }
    };

    let mut next_node_id = prev_state.active_node_id.clone();
    let mut next_group_id = prev_state.active_group_id.clone();
    if !target.preferred_group_id.is_empty() {
        if let Ok(groups) = s.store.list_groups() {
            if groups.iter().any(|g| g.id == target.preferred_group_id) {
                next_group_id = target.preferred_group_id.clone();
                next_node_id.clear();
            }
        }
    } else if !target.preferred_node_id.is_empty()
        && s.store.get_node(&target.preferred_node_id).is_some()
    {
        next_node_id = target.preferred_node_id.clone();
        next_group_id.clear();
    }

    let mut ts_changed = false;
    if let (Some(want_ts), Some(ref prev_ts_cfg)) = (target.tailscale_enabled, &prev_ts) {
        if prev_ts_cfg.enabled != want_ts {
            let mut updated_ts = prev_ts_cfg.clone();
            updated_ts.enabled = want_ts;
            updated_ts.auth_key.clear();
            updated_ts.has_auth_key = false;
            updated_ts.clear_auth_key = false;
            if s.store
                .put_setting(TAILSCALE_SETTING_KEY, &updated_ts)
                .is_ok()
            {
                ts_changed = true;
            }
        }
    }

    let mut reloaded = false;
    if s.ensure_orchestrator().status().running {
        if let Err(err) = s
            .reconcile_runtime(&next_node_id, &next_group_id, prev_state.tun_enabled)
            .await
        {
            s.set_active_routing_profile_id(&prev_profile_id);
            let _ = s
                .store
                .put_setting(ACTIVE_PROFILE_SETTING_KEY, &prev_profile_id);
            if ts_changed {
                if let Some(mut rb_ts) = prev_ts {
                    rb_ts.auth_key.clear();
                    rb_ts.has_auth_key = false;
                    rb_ts.clear_auth_key = false;
                    let _ = s.store.put_setting(TAILSCALE_SETTING_KEY, &rb_ts);
                }
            }
            let _ = s.routing_profile();
            return Err(err);
        }
        reloaded = true;
        if prev_ipv6 != routing.ipv6_enabled() || ts_changed {
            s.resync_transparent_firewall_on_routing_change().await;
        }
    } else if next_node_id != prev_state.active_node_id
        || next_group_id != prev_state.active_group_id
    {
        s.persist_runtime_selection(&next_node_id, &next_group_id, prev_state.tun_enabled);
    }
    if routing.effective_outage_policy() != "kill_switch" || routing.mode == "direct" {
        let (tripped, _, intended) = s.kill_switch_snapshot();
        if tripped {
            let orch = s.ensure_orchestrator();
            if orch.status().running {
                let proxy_ok = if !intended.is_empty() {
                    orch.hot_switch("proxy", &intended).await.is_ok()
                } else {
                    true
                };
                let lb_ok = orch.restore_all_lb_shards().await.is_ok();
                if proxy_ok && lb_ok {
                    s.clear_kill_switch();
                } else {
                    s.schedule_short_outage_retry(Duration::from_secs(5));
                }
            } else {
                s.clear_kill_switch();
            }
        }
    }

    let (profiles, active_id) = s.profile_summaries().unwrap_or_default();
    Ok(Json(json!({
        "active_id": active_id,
        "reloaded": reloaded,
        "routing": routing,
        "profiles": profiles,
    })))
}

pub async fn handle_get_rulesets(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Vec<RuleSetSpec>>, ApiError> {
    let specs = s.effective_rule_sets().map_err(ApiError::internal)?;
    Ok(Json(specs))
}

pub async fn handle_post_rulesets(
    State(s): State<Arc<ApiServer>>,
    Json(mut spec): Json<RuleSetSpec>,
) -> Result<Json<Vec<RuleSetSpec>>, ApiError> {
    if spec.id.trim().is_empty() {
        spec.id = spec.tag.trim().to_string();
    }
    spec.id = spec.id.trim().to_string();
    spec.tag = spec.tag.trim().to_string();
    if spec.id.is_empty() || spec.tag.is_empty() {
        return Err(ApiError::bad_request("id and tag are required"));
    }
    if spec.tag.contains('/')
        || spec.tag.contains('\\')
        || spec.tag.contains("..")
        || spec.id.contains('/')
        || spec.id.contains('\\')
        || spec.id.contains("..")
    {
        return Err(ApiError::bad_request(
            "id and tag cannot contain path separators or '..'",
        ));
    }
    spec.source_type = spec.source_type.trim().to_string();
    if spec.source_type.is_empty() {
        spec.source_type = "remote".into();
    }
    let rs_dir = s.rule_set_dir();
    match spec.source_type.as_str() {
        "remote" => {
            spec.url = validate_ruleset_url(&spec.url).map_err(ApiError::bad_request)?;
            spec.local_path = sanitize_ruleset_path(&rs_dir, &spec.tag, &spec.local_path)
                .map_err(ApiError::bad_request)?;
        }
        "local" => {
            spec.local_path = sanitize_ruleset_path(&rs_dir, &spec.tag, &spec.local_path)
                .map_err(ApiError::bad_request)?;
        }
        "inline" => {
            spec.local_path.clear();
        }
        _ => {
            return Err(ApiError::bad_request(
                "source_type must be remote, local, or inline",
            ));
        }
    }
    let _op = s.op_mu.lock().await;
    s.store
        .save_rule_set(RuleSetRecord {
            id: spec.id.clone(),
            tag: spec.tag,
            format: spec.format,
            source_type: spec.source_type,
            url: spec.url,
            local_path: spec.local_path,
            update_interval: spec.update_interval,
            enabled: spec.enabled,
            last_synced_at: spec.last_synced_at,
            size_bytes: spec.size_bytes,
        })
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mut deleted = s.deleted_builtin_ruleset_ids();
    if deleted.remove(&spec.id) {
        let _ = s.set_deleted_builtin_ruleset_ids(&deleted);
    }
    let specs = s.effective_rule_sets().map_err(ApiError::internal)?;
    Ok(Json(specs))
}

#[derive(Deserialize, Default)]
pub struct SyncRuleSetsReq {
    #[serde(default)]
    ids: Vec<String>,
}

pub async fn handle_sync_rulesets(
    State(s): State<Arc<ApiServer>>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: SyncRuleSetsReq = if body.is_empty() {
        SyncRuleSetsReq::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let want_ids: HashSet<String> = req.ids.into_iter().collect();
    let (results, errs, synced_count, reloaded) = s
        .sync_rule_sets_internal(&want_ids)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "rule_sets": results,
        "errors": errs,
        "synced_count": synced_count,
        "reloaded": reloaded,
    })))
}

pub async fn handle_delete_ruleset(
    State(s): State<Arc<ApiServer>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Vec<RuleSetSpec>>, ApiError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ApiError::bad_request("rule set id is required"));
    }
    let _op = s.op_mu.lock().await;
    let specs = s.effective_rule_sets().map_err(ApiError::internal)?;
    let Some(target) = specs.into_iter().find(|sp| sp.id == id) else {
        return Err(ApiError::not_found("rule set not found"));
    };
    if id.starts_with("builtin-") {
        let mut deleted = s.deleted_builtin_ruleset_ids();
        deleted.insert(id.to_string());
        s.set_deleted_builtin_ruleset_ids(&deleted)
            .map_err(ApiError::internal)?;
        match s.store.delete_rule_set(id) {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(e) => return Err(ApiError::internal(e.to_string())),
        }
    } else {
        match s.store.delete_rule_set(id) {
            Ok(()) => {}
            Err(StorageError::NotFound) => return Err(ApiError::not_found("rule set not found")),
            Err(e) => return Err(ApiError::internal(e.to_string())),
        }
    }
    if !target.local_path.is_empty() {
        if let Ok(safe) = sanitize_ruleset_path(&s.rule_set_dir(), &target.tag, &target.local_path)
        {
            let _ = std::fs::remove_file(safe);
        }
    }
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        let _ = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await;
    }
    let updated = s.effective_rule_sets().map_err(ApiError::internal)?;
    Ok(Json(updated))
}

pub async fn handle_restore_builtin_rulesets(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Vec<RuleSetSpec>>, ApiError> {
    let _op = s.op_mu.lock().await;
    s.set_deleted_builtin_ruleset_ids(&HashSet::new())
        .map_err(ApiError::internal)?;
    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        let _ = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await;
    }
    let updated = s.effective_rule_sets().map_err(ApiError::internal)?;
    Ok(Json(updated))
}

pub async fn handle_get_preferences(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Preferences>, ApiError> {
    let p = s.preferences().map_err(ApiError::internal)?;
    Ok(Json(p))
}

pub async fn handle_put_preferences(
    State(s): State<Arc<ApiServer>>,
    Json(p): Json<Preferences>,
) -> Result<Json<Preferences>, ApiError> {
    p.validate().map_err(ApiError::bad_request)?;
    let _op_guard = s.op_mu.lock().await;
    let old_prefs = s.preferences().ok();
    let old_profile = s
        .routing_profile()
        .unwrap_or_else(|_| RoutingProfile::default_profile());
    s.store
        .put_setting("app.preferences", &p)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let updated_profile = sync_routing_from_preferences(old_profile.clone(), &p);
    if let Err(e) = s.save_routing_profile(updated_profile) {
        if let Some(ref op) = old_prefs {
            let _ = s.store.put_setting("app.preferences", op);
        }
        return Err(ApiError::internal(e));
    }

    if s.ensure_orchestrator().status().running {
        let rs = s.runtime_state();
        if let Err(apply_err) = s
            .reconcile_runtime(&rs.active_node_id, &rs.active_group_id, rs.tun_enabled)
            .await
        {
            if let Some(ref op) = old_prefs {
                let _ = s.store.put_setting("app.preferences", op);
            }
            let _ = s.save_routing_profile(old_profile);
            return Err(ApiError::internal(format!(
                "应用失败，已恢复旧设置：{}",
                apply_err.message
            )));
        }
    }
    Ok(Json(p))
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    #[test]
    fn profile_summary_includes_inactive_rules_and_distinguishes_read_failure() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::storage::Store::open(&dir.path().join("test.db")).unwrap());
        let server = ApiServer::new(store, crate::appconfig::AppConfig::default());
        let mut metas = server.list_profile_metas().unwrap();
        metas.push(RoutingProfileMeta {
            id: "other".into(),
            name: "Other".into(),
            ..Default::default()
        });
        server.save_profile_metas(&metas).unwrap();
        let mut doc = RoutingProfile::default_profile();
        doc.custom_rules = ["node-b", "node-b", "direct"]
            .into_iter()
            .map(|outbound| crate::ruleset::RoutingRule {
                outbound: outbound.into(),
                enabled: false,
                ..Default::default()
            })
            .collect();
        server.save_routing_profile_by_id("other", doc).unwrap();
        let other = || {
            server
                .profile_summaries()
                .unwrap()
                .0
                .into_iter()
                .find(|p| p.meta.id == "other")
                .unwrap()
        };
        let inactive = other();
        assert!(!inactive.active);
        assert_eq!(inactive.referenced_outbounds.unwrap(), ["direct", "node-b"]);
        server
            .store
            .save_routing_profile(&RoutingProfileRecord {
                id: "other".into(),
                document: serde_json::json!({"custom_rules": "invalid"}),
                updated_at: String::new(),
            })
            .unwrap();
        assert!(other().referenced_outbounds.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_ruleset_path_blocks_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("rulesets");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let link = base.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert!(sanitize_ruleset_path(&base, "ok", "ok.srs").is_ok());
        assert!(sanitize_ruleset_path(&base, "bad", "../outside/evil.srs").is_err());
        assert!(sanitize_ruleset_path(&base, "sym", "escape/evil.srs").is_err());
        let file_link = base.join("leaf.srs");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &file_link).unwrap();
        assert!(sanitize_ruleset_path(&base, "leaf", "leaf.srs").is_err());
    }
}
