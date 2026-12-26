// SPDX-License-Identifier: MPL-2.0

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use futures_util::StreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command as TokioCommand;
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex, Semaphore};
use zeroize::Zeroizing;

use crate::config::{ListenConfig, Node, Protocol};
use crate::fileutil;
use crate::ruleset::{RoutingProfile, RuleSetSpec, TailscaleConfig};
use crate::singbox::clashapi::ClashClient;
use crate::singbox::compiler::ScopedTags;
use crate::singbox::outbounds::{
    cronet_available, group_auto_tag, group_lb_tag, group_tag, lb_shard_selector_tag, node_tag,
    BLOCK_OUTBOUND_TAG, LINUX_AUTO_REDIRECT_OUTPUT_MARK,
};
use crate::singbox::system_mesh::{SystemTailscaleInfo, SystemZeroTierInfo};
use crate::singbox::{self, CompileInput, InterfaceDirectSubnet};
use crate::storage::{canonical_failover_trigger, canonical_group_strategy, Group};
use crate::tun;
use crate::version::USER_AGENT;
use crate::xray::{self, BridgeSpec};

const DEFAULT_LOG_CAPACITY: usize = 2000;
const DEFAULT_READY_WAIT: Duration = Duration::from_secs(6);
const PROBE_CONCURRENCY: usize = 16;
const DEFAULT_SPEED_DOWN_URL: &str = "https://speed.cloudflare.com/__down?bytes=10000000";
const DEFAULT_SPEED_UP_URL: &str = "https://speed.cloudflare.com/__up";
const SPEED_BATCH_SIZE: usize = 8;
const SPEED_CONCURRENCY: usize = 2;

#[derive(Debug, Clone)]
pub struct OrchestratorOptions {
    pub work_dir: PathBuf,
    pub singbox_binary: String,
    pub xray_binary: String,
    pub log_capacity: usize,
    pub ready_timeout: Duration,
}

impl Default for OrchestratorOptions {
    fn default() -> Self {
        Self {
            work_dir: std::env::temp_dir(),
            singbox_binary: String::new(),
            xray_binary: String::new(),
            log_capacity: DEFAULT_LOG_CAPACITY,
            ready_timeout: DEFAULT_READY_WAIT,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApplyInput {
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub listeners: Vec<ListenConfig>,
    pub routing: RoutingProfile,
    pub rule_sets: Vec<RuleSetSpec>,
    pub active_node_id: String,
    pub active_group_id: String,
    pub mixed_listen: String,
    pub mixed_port: i32,
    pub default_interface: String,
    pub secondary_nic_subnets: Vec<InterfaceDirectSubnet>,
    pub tproxy_listen: String,
    pub tproxy_port: i32,
    pub router_tun_stack: String,
    pub dns_listen: String,
    pub dns_port: i32,
    pub default_mark: u32,
    pub clash_api_port: i32,
    pub clash_api_secret: String,
    pub enable_tun: bool,
    pub tun_stack: String,
    pub multi_nic: bool,
    pub android_mode: bool,
    pub protect_path: String,
    pub owner_path: String,
    pub android_netif_path: String,
    pub android_native_tun: bool,
    pub android_tun_fd: i32,
    pub android_tun_mtu: i32,
    pub android_tun_generation: u64,
    pub sudo_password: Option<Zeroizing<Vec<u8>>>,
    pub high_latency_ms: i32,
    pub health_priority_rule: String,
    pub probe_url: String,
    pub connect_timeout_seconds: i32,
    pub resolved_node_ips: HashMap<String, Vec<String>>,
    pub tailscale: Option<TailscaleConfig>,
    pub tailscale_state_dir: String,
    pub tailscale_status_path: String,
    pub system_tailscale: Option<SystemTailscaleInfo>,
    pub system_zerotier: Option<SystemZeroTierInfo>,
    pub tun_exclude_interfaces: Option<Vec<String>>,
    pub supports_native_load_balance: bool,
    pub supports_native_load_balance_v2: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OrchestratorStatus {
    pub running: bool,
    pub singbox_running: bool,
    pub xray_running: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub singbox_pid: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub xray_pid: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_group_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_tag: String,
    pub tun_enabled: bool,
    pub android_mode: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub mixed_port: i32,
    #[serde(skip)]
    pub app_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub clash_api_port: i32,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub uptime_seconds: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_naive: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_singbox: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_xray: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp: String,
    pub core: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeOptions {
    pub mode: String,
    pub test_url: String,
    pub speed_down_url: String,
    pub speed_up_url: String,
    pub local_dns: String,
    pub android_mode: bool,
    pub protect_path: String,
    pub android_netif_path: String,
    pub default_mark: u32,
    pub default_interface: String,
    pub disable_ipv6: bool,
    pub timeout: Duration,
    pub all_nodes: Vec<Node>,
    pub all_groups: Vec<Group>,
    pub group_detour_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbeResult {
    #[serde(skip)]
    pub superseded: bool,
    pub node_id: String,
    pub latency_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub ping_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub down_speed_mbps: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub up_speed_mbps: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

#[derive(Clone)]
struct ManagedProc {
    pid: u32,
    cfg_path: String,
    sudo_pass: Option<Zeroizing<Vec<u8>>>,
    exited_rx: watch::Receiver<Option<Result<i32, String>>>,
}

impl ManagedProc {
    fn is_alive(&self) -> bool {
        self.exited_rx.borrow().is_none()
    }
}

type OutboundFailCallback = Arc<dyn Fn(String, String) + Send + Sync>;
type UnexpectedExitCallback = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NativeLbPoolStatus {
    #[serde(default)]
    pub strategy: String,
    #[serde(default)]
    pub max_nodes: i32,
    #[serde(default)]
    pub active: Vec<String>,
    #[serde(default)]
    pub reserve: Vec<String>,
    #[serde(default)]
    pub cooled: Vec<String>,
    #[serde(default)]
    pub failed: Vec<String>,
}

pub(crate) struct StartupSelectorSync {
    pub(crate) mode_synced: bool,
    pub(crate) active_tag_synced: bool,
    pub(crate) confirmed_active_tag: String,
    pub(crate) confirmed_group_selections: HashMap<String, String>,
    pub(crate) confirmed_lb_shard_selections: HashMap<String, String>,
    pub(crate) drift_pending: bool,
    pub(crate) errors: Vec<String>,
}

struct InnerState {
    singbox_binary: String,
    xray_binary: String,
    singbox_proc: Option<ManagedProc>,
    xray_proc: Option<ManagedProc>,
    xray_expected: bool,
    running: bool,
    started_at: Option<Instant>,
    stopping: bool,
    topology_hash: String,
    scoped_tags: Arc<ScopedTags>,
    included_tags: HashSet<String>,
    group_selections: HashMap<String, String>,
    desired_group_selections: HashMap<String, String>,
    desired_clash_mode: String,
    clash_mode_synced: bool,
    desired_active_tag: String,
    active_tag_synced: bool,
    selector_drift_pending: bool,
    lb_shard_targets: HashMap<String, Vec<String>>,
    lb_shard_selections: HashMap<String, String>,
    desired_lb_shard_selections: HashMap<String, String>,
    lb_native_selectors: HashMap<String, String>,
    #[cfg(test)]
    mock_running: bool,
    active_node_id: String,
    active_group_id: String,
    active_tag: String,
    tun_enabled: bool,
    android_mode: bool,
    mixed_port: i32,
    app_packages: Vec<String>,
    clash_api_port: i32,
    clash_api_secret: String,
    clash: Option<ClashClient>,
    core_ctrl_addr: String,
    core_ctrl_token: String,
    tailscale_status_token: String,
    skipped_naive: Vec<String>,
    last_error: String,
    resolved_sb: String,
    resolved_xray: String,
    last_apply_input: Option<ApplyInput>,
    core_mem_limit: String,
    core_go_gc: i32,
    unexpected_exit_fn: Option<UnexpectedExitCallback>,
}

#[derive(Default)]
struct TsTelemetry {
    auth_url: String,
    last_error: String,
    updated_at: Option<chrono::DateTime<Utc>>,
    status_path: String,
}

fn refresh_selector_drift_flag(st: &mut InnerState) {
    let groups_aligned = st
        .desired_group_selections
        .iter()
        .all(|(gid, desired)| st.group_selections.get(gid) == Some(desired));
    let shards_aligned = st
        .desired_lb_shard_selections
        .iter()
        .all(|(sel_tag, desired)| st.lb_shard_selections.get(sel_tag) == Some(desired));
    st.selector_drift_pending =
        !(st.clash_mode_synced && st.active_tag_synced && groups_aligned && shards_aligned);
}

pub struct Orchestrator {
    op_mu: AsyncMutex<()>,
    work_dir: PathBuf,
    ready_timeout: Duration,
    state: RwLock<InnerState>,

    log_mu: Mutex<VecDeque<LogEntry>>,
    log_cap: usize,
    log_seq: AtomicU64,
    log_tx: broadcast::Sender<LogEntry>,

    secrets: RwLock<Vec<String>>,
    ephemeral_secrets: RwLock<Vec<(u64, String)>>,
    ephemeral_secret_seq: AtomicU64,
    group_sel_cache: Mutex<Option<(Instant, HashMap<String, String>)>>,
    lb_pool_cache: Mutex<Option<(Instant, HashMap<String, NativeLbPoolStatus>)>>,
    on_outbound_failure: RwLock<Option<OutboundFailCallback>>,
    last_fail_emit: Mutex<HashMap<String, Instant>>,
    ts_telemetry: RwLock<TsTelemetry>,
    android_sandbox_sem: Arc<Semaphore>,
    child_extra_env: RwLock<Vec<(String, String)>>,
}

impl Orchestrator {
    pub fn new(opts: OrchestratorOptions) -> Arc<Self> {
        let work_dir = if opts.work_dir.as_os_str().is_empty() {
            std::env::temp_dir()
        } else {
            opts.work_dir
        };
        let log_cap = if opts.log_capacity == 0 {
            DEFAULT_LOG_CAPACITY
        } else {
            opts.log_capacity
        };
        let ready_timeout = if opts.ready_timeout.is_zero() {
            DEFAULT_READY_WAIT
        } else {
            opts.ready_timeout
        };
        let (log_tx, _) = broadcast::channel(256);

        Arc::new(Self {
            op_mu: AsyncMutex::new(()),
            work_dir,
            ready_timeout,
            state: RwLock::new(InnerState {
                singbox_binary: opts.singbox_binary.trim().to_string(),
                xray_binary: opts.xray_binary.trim().to_string(),
                singbox_proc: None,
                xray_proc: None,
                xray_expected: false,
                running: false,
                started_at: None,
                stopping: false,
                topology_hash: String::new(),
                scoped_tags: Arc::default(),
                included_tags: HashSet::new(),
                group_selections: HashMap::new(),
                desired_group_selections: HashMap::new(),
                desired_clash_mode: String::new(),
                clash_mode_synced: true,
                desired_active_tag: String::new(),
                active_tag_synced: true,
                selector_drift_pending: false,
                lb_shard_targets: HashMap::new(),
                lb_shard_selections: HashMap::new(),
                desired_lb_shard_selections: HashMap::new(),
                lb_native_selectors: HashMap::new(),
                #[cfg(test)]
                mock_running: false,
                active_node_id: String::new(),
                active_group_id: String::new(),
                active_tag: String::new(),
                tun_enabled: false,
                android_mode: false,
                mixed_port: 0,
                app_packages: Vec::new(),
                clash_api_port: 0,
                clash_api_secret: String::new(),
                clash: None,
                core_ctrl_addr: String::new(),
                core_ctrl_token: String::new(),
                tailscale_status_token: String::new(),
                skipped_naive: Vec::new(),
                last_error: String::new(),
                resolved_sb: String::new(),
                resolved_xray: String::new(),
                last_apply_input: None,
                core_mem_limit: String::new(),
                core_go_gc: 0,
                unexpected_exit_fn: None,
            }),
            log_mu: Mutex::new(VecDeque::with_capacity(log_cap.min(256))),
            log_cap,
            log_seq: AtomicU64::new(0),
            log_tx,
            secrets: RwLock::new(Vec::new()),
            ephemeral_secrets: RwLock::new(Vec::new()),
            ephemeral_secret_seq: AtomicU64::new(1),
            group_sel_cache: Mutex::new(None),
            lb_pool_cache: Mutex::new(None),
            on_outbound_failure: RwLock::new(None),
            last_fail_emit: Mutex::new(HashMap::new()),
            ts_telemetry: RwLock::new(TsTelemetry::default()),
            android_sandbox_sem: Arc::new(Semaphore::new(1)),
            child_extra_env: RwLock::new(Vec::new()),
        })
    }

    pub fn set_child_extra_env(&self, extra: Vec<(String, String)>) {
        *self.child_extra_env.write().unwrap() = extra;
    }

    pub fn set_binaries(&self, singbox_path: &str, xray_path: &str) {
        let mut st = self.state.write().unwrap();
        if !singbox_path.trim().is_empty() {
            st.singbox_binary = singbox_path.trim().to_string();
        }
        if !xray_path.trim().is_empty() {
            st.xray_binary = xray_path.trim().to_string();
        }
    }

    pub(crate) fn core_memory_tuning(&self) -> (String, i32) {
        let st = self.state.read().unwrap();
        (st.core_mem_limit.clone(), st.core_go_gc)
    }

    pub fn set_core_memory_tuning(&self, mem_limit: &str, gc_percent: i32) {
        let trimmed = mem_limit.trim();
        let mut st = self.state.write().unwrap();
        if st.core_mem_limit != trimmed || st.core_go_gc != gc_percent {
            st.core_mem_limit = trimmed.to_string();
            st.core_go_gc = gc_percent;
            st.topology_hash.clear();
        }
    }

    pub fn set_outbound_failure_handler(&self, cb: OutboundFailCallback) {
        *self.on_outbound_failure.write().unwrap() = Some(cb);
    }

    pub fn set_unexpected_exit_handler(&self, cb: UnexpectedExitCallback) {
        self.state.write().unwrap().unexpected_exit_fn = Some(cb);
    }

    pub fn core_control_endpoint(&self) -> (String, String) {
        let st = self.state.read().unwrap();
        if !st.running {
            return (String::new(), String::new());
        }
        (st.core_ctrl_addr.clone(), st.core_ctrl_token.clone())
    }

    pub fn tailscale_status_token(&self) -> String {
        let st = self.state.read().unwrap();
        if !st.running {
            return String::new();
        }
        st.tailscale_status_token.clone()
    }

    pub fn tailscale_log_telemetry(&self) -> (String, String, Option<chrono::DateTime<Utc>>) {
        let ts = self.ts_telemetry.read().unwrap();
        (ts.auth_url.clone(), ts.last_error.clone(), ts.updated_at)
    }

    fn reset_tailscale_telemetry(&self, status_path: &str) {
        let prev = {
            let mut ts = self.ts_telemetry.write().unwrap();
            let prev = ts.status_path.clone();
            ts.auth_url.clear();
            ts.last_error.clear();
            ts.updated_at = None;
            ts.status_path = status_path.trim().to_string();
            prev
        };
        if !prev.is_empty() {
            let _ = std::fs::remove_file(&prev);
        }
        if !status_path.is_empty() && status_path != prev {
            let _ = std::fs::remove_file(status_path);
        }
    }

    pub fn resolve_singbox_binary(&self) -> Result<String, String> {
        let cfg = self.state.read().unwrap().singbox_binary.clone();
        resolve_binary("sing-box", &cfg, "PRISMRAY_SINGBOX_BINARY", "libsingbox.so")
    }

    pub fn resolve_xray_binary(&self) -> Result<String, String> {
        let cfg = self.state.read().unwrap().xray_binary.clone();
        resolve_binary("xray", &cfg, "PRISMRAY_XRAY_BINARY", "libxray.so")
    }

    pub fn clash_client(&self) -> Option<ClashClient> {
        let st = self.state.read().unwrap();
        if !st.running {
            return None;
        }
        st.clash.clone()
    }

    pub fn has_loaded_tag(&self, tag: &str) -> bool {
        let st = self.state.read().unwrap();
        st.running && st.included_tags.contains(tag)
    }

    pub(crate) fn scoped_member_tag(&self, node: &str, group: &str) -> String {
        self.state.read().unwrap().scoped_tags.member(node, group)
    }

    pub(crate) fn original_tag(&self, tag: &str) -> String {
        self.state
            .read()
            .unwrap()
            .scoped_tags
            .original(tag)
            .to_owned()
    }

    pub(crate) fn is_scoped_tag(&self, tag: &str) -> bool {
        self.state
            .read()
            .unwrap()
            .scoped_tags
            .originals
            .contains_key(tag)
    }

    pub(crate) fn base_node_id(&self, tag: &str) -> String {
        let st = self.state.read().unwrap();
        let original = st.scoped_tags.original(tag.trim());
        original
            .strip_prefix("node-")
            .unwrap_or(original)
            .to_owned()
    }

    pub fn loaded_tags(&self) -> Vec<String> {
        let st = self.state.read().unwrap();
        if !st.running {
            return Vec::new();
        }
        let mut out: Vec<String> = st.included_tags.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn status(&self) -> OrchestratorStatus {
        let st = self.state.read().unwrap();
        #[cfg(test)]
        let mock_up = st.mock_running;
        #[cfg(not(test))]
        let mock_up = false;
        let sb_up = st.singbox_proc.as_ref().is_some_and(ManagedProc::is_alive) || mock_up;
        let x_up = st.xray_proc.as_ref().is_some_and(ManagedProc::is_alive);
        let running = st.running && sb_up;
        OrchestratorStatus {
            running,
            singbox_running: sb_up,
            xray_running: x_up,
            singbox_pid: st.singbox_proc.as_ref().map(|p| p.pid).unwrap_or(0),
            xray_pid: st.xray_proc.as_ref().map(|p| p.pid).unwrap_or(0),
            active_node_id: st.active_node_id.clone(),
            active_group_id: st.active_group_id.clone(),
            active_tag: st.active_tag.clone(),
            tun_enabled: st.tun_enabled && sb_up,
            android_mode: st.android_mode,
            mixed_port: st.mixed_port,
            app_packages: st.app_packages.clone(),
            clash_api_port: st.clash_api_port,
            uptime_seconds: if running {
                st.started_at
                    .map(|t| t.elapsed().as_secs() as i64)
                    .unwrap_or(0)
            } else {
                0
            },
            last_error: st.last_error.clone(),
            skipped_naive: st.skipped_naive.clone(),
            resolved_singbox: st.resolved_sb.clone(),
            resolved_xray: st.resolved_xray.clone(),
        }
    }

    pub fn log_history(&self, limit: usize) -> Vec<LogEntry> {
        let q = self.log_mu.lock().unwrap();
        let n = if limit > 0 && limit < q.len() {
            limit
        } else {
            q.len()
        };
        q.iter().skip(q.len() - n).cloned().collect()
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.log_tx.subscribe()
    }

    pub fn append_log(&self, core: &str, level: &str, raw_msg: &str) {
        let mut msg = strip_ansi(raw_msg).trim().to_string();
        if msg.is_empty() {
            return;
        }
        if core == "sing-box"
            && msg.contains("initialize package manager")
            && msg.contains("/data/system/packages.xml")
        {
            return;
        }
        msg = self.redact_string(&msg);
        let eff_level = if level.is_empty() {
            infer_log_level(&msg).to_string()
        } else {
            level.to_ascii_lowercase()
        };
        if core == "sing-box" {
            let trimmed = singbox_timestamp_prefix_re()
                .replace(&msg, "")
                .trim()
                .to_string();
            if !trimmed.is_empty() {
                msg = trimmed;
            }
        }
        let entry = LogEntry {
            seq: self.log_seq.fetch_add(1, Ordering::Relaxed) + 1,
            timestamp: chrono::Local::now().to_rfc3339(),
            core: core.to_string(),
            level: eff_level.clone(),
            message: msg.clone(),
        };
        {
            let mut q = self.log_mu.lock().unwrap();
            if q.len() >= self.log_cap {
                q.pop_front();
            }
            q.push_back(entry.clone());
        }
        let _ = self.log_tx.send(entry);

        if core == "sing-box" || core == "xray" {
            if core == "sing-box" {
                self.inspect_tailscale_log(&eff_level, &msg);
            }
            if is_outbound_failure_line(&eff_level, &msg) {
                let matched_tag = if core == "sing-box" {
                    outbound_node_log_re()
                        .captures(&msg)
                        .and_then(|cap| cap.get(1))
                        .map(|m| m.as_str().to_string())
                } else {
                    xray_bridge_out_re()
                        .captures(&msg)
                        .and_then(|cap| cap.get(1))
                        .map(|m| format!("node-{}", m.as_str()))
                };
                if let Some(tag) = matched_tag {
                    let is_timeout = is_explicit_timeout_line(&msg);
                    let throttle_key =
                        format!("{tag}|{}", if is_timeout { "timeout" } else { "err" });
                    let allow = {
                        let mut th = self.last_fail_emit.lock().unwrap();
                        let now = Instant::now();
                        if th.len() > 256 {
                            th.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(300));
                        }
                        let ok = th.get(&throttle_key).is_none_or(|prev| {
                            now.duration_since(*prev) >= Duration::from_millis(400)
                        });
                        if ok {
                            th.insert(throttle_key, now);
                        }
                        ok
                    };
                    if allow {
                        if let Some(cb) = self.on_outbound_failure.read().unwrap().clone() {
                            let msg_cp = msg;
                            tokio::spawn(async move {
                                cb(tag, msg_cp);
                            });
                        }
                    }
                }
            }
        }
    }

    fn inspect_tailscale_log(&self, level: &str, msg: &str) {
        let low = msg.to_ascii_lowercase();
        if !low.contains("tailscale") && !low.contains("tsnet") {
            return;
        }
        if let Some(cap) = tailscale_auth_url_re().captures(msg) {
            if let Some(m) = cap.get(1) {
                let mut ts = self.ts_telemetry.write().unwrap();
                ts.auth_url = m.as_str().trim().to_string();
                ts.updated_at = Some(Utc::now());
                return;
            }
        }
        if level == "error"
            || level == "fatal"
            || low.contains("fatal[")
            || low.contains("post-start endpoint/tailscale")
        {
            let mut ts = self.ts_telemetry.write().unwrap();
            ts.last_error = msg.to_string();
            ts.updated_at = Some(Utc::now());
        }
    }

    pub async fn apply(self: &Arc<Self>, input: ApplyInput) -> Result<OrchestratorStatus, String> {
        let _guard = self.op_mu.lock().await;
        self.apply_locked(input, true).await
    }

    async fn apply_locked(
        self: &Arc<Self>,
        mut input: ApplyInput,
        allow_rollback: bool,
    ) -> Result<OrchestratorStatus, String> {
        self.register_secrets(&input);
        if input.mixed_port <= 0 {
            input.mixed_port = 10808;
        }
        let sb_bin = match self.resolve_singbox_binary() {
            Ok(p) => p,
            Err(e) => {
                self.set_last_error(&e);
                return Err(e);
            }
        };
        let include_naive = cronet_available(&sb_bin);
        let core_meta = crate::api::capabilities::detect_core_meta(&sb_bin);
        let supports_native_load_balance =
            input.supports_native_load_balance || core_meta.has_load_balance;
        let supports_native_load_balance_v2 =
            input.supports_native_load_balance_v2 || core_meta.has_load_balance_v2;
        if !supports_native_load_balance
            && input.groups.iter().any(|g| {
                canonical_group_strategy(&g.strategy) == "loadbalance"
                    && matches!(
                        crate::storage::canonical_load_balance_mode(&g.load_balance_mode),
                        "random" | "round_robin"
                    )
            })
        {
            self.append_log(
                "system",
                "warn",
                "当前 sing-box 核心不支持原生按连接负载均衡，已自动回退至域名分片模式 (domain_hash)",
            );
        }
        let topo_hash = topology_fingerprint(
            &input,
            include_naive,
            supports_native_load_balance,
            supports_native_load_balance_v2,
        );

        if self.try_hot_switch(&input, &topo_hash).await {
            self.state.write().unwrap().last_apply_input = Some(input);
            return Ok(self.status());
        }

        if input.clash_api_port <= 0 {
            input.clash_api_port = free_port()?;
        }
        if input.clash_api_secret.trim().is_empty() {
            input.clash_api_secret = random_hex_secret(16);
            self.register_literal_secret(&input.clash_api_secret);
        }

        let mut xray_mark = 0u32;
        if !input.android_mode && cfg!(target_os = "linux") {
            if input.enable_tun
                && input.tproxy_port == 0
                && input.router_tun_stack.trim().is_empty()
            {
                xray_mark = LINUX_AUTO_REDIRECT_OUTPUT_MARK;
            } else if (input.tproxy_port > 0 || !input.router_tun_stack.trim().is_empty())
                && input.default_mark != 0
            {
                xray_mark = input.default_mark;
            }
        }

        let xray_bridge_user = format!("prx-{}", random_hex_secret(8));
        let xray_bridge_pass = random_hex_secret(16);
        let mut xray_specs: Vec<BridgeSpec> = Vec::new();
        let mut bridge_ports: HashMap<String, i32> = HashMap::new();
        for n in &input.nodes {
            if n.id.is_empty() || !n.requires_xray() {
                continue;
            }
            if n.protocol == Protocol::Naive && !include_naive {
                continue;
            }
            let p = free_port()?;
            bridge_ports.insert(n.id.clone(), p);
            xray_specs.push(BridgeSpec {
                node: n.clone(),
                listen_port: p,
                auth_username: xray_bridge_user.clone(),
                auth_password: xray_bridge_pass.clone(),
            });
        }
        if !xray_specs.is_empty() {
            self.register_literal_secret(&xray_bridge_pass);
        }

        let _ = std::fs::create_dir_all(&self.work_dir);

        let mut xray_bin = String::new();
        let mut xray_cfg_path = String::new();
        let mut xray_use_sudo = false;
        if !xray_specs.is_empty() {
            xray_bin = match self.resolve_xray_binary() {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!(
                        "Xray coprocessor required by nodes ({}): {e}",
                        xray_specs.len()
                    );
                    self.set_last_error(&msg);
                    return Err(msg);
                }
            };
            let mut xray_default_mark = 0u32;
            if xray_mark != 0 {
                if tun::has_mark_capability(&xray_bin) {
                    xray_default_mark = xray_mark;
                } else if input.sudo_password.as_ref().is_some_and(|p| !p.is_empty()) {
                    xray_default_mark = xray_mark;
                    xray_use_sudo = true;
                }
            }
            let xray_iface = if !input.android_mode
                && (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
            {
                input.default_interface.trim()
            } else {
                ""
            };
            let xray_doc = xray::generate_sidecar_config_with_interface(
                &xray_specs,
                map_xray_log_level(&input.routing.log_level),
                xray_default_mark,
                xray_iface,
            )?;
            let xray_json = xray_doc.to_json().map_err(|e| e.to_string())?;
            let xp = self.work_dir.join("xray-sidecar.json");
            fileutil::write_private(&xp, &xray_json).map_err(|e| e.to_string())?;
            xray_cfg_path = xp.to_string_lossy().into_owned();
            let wd = self.effective_work_dir();
            if let Err(e) = run_preflight(
                &xray_bin,
                &["run", "-test", "-config", &xray_cfg_path],
                Some(&wd),
            )
            .await
            {
                let msg = self.redact_string(&format!("xray config check failed: {e}"));
                self.append_log("xray", "error", &msg);
                self.set_last_error(&msg);
                return Err(msg);
            }
        }

        let app_packages = if input.android_mode {
            collect_android_rule_packages(&input.routing)
        } else {
            Vec::new()
        };

        if let Some(ref ts) = input.tailscale {
            if !ts.auth_key.is_empty() {
                self.register_literal_secret(&ts.auth_key);
            }
        }

        let cache_db_path = self.work_dir.join("cache.db");
        let compiled = singbox::compile(CompileInput {
            nodes: input.nodes.clone(),
            groups: input.groups.clone(),
            listeners: input.listeners.clone(),
            routing: input.routing.clone(),
            rule_sets: input.rule_sets.clone(),
            active_node_id: input.active_node_id.clone(),
            active_group_id: input.active_group_id.clone(),
            mixed_listen: input.mixed_listen.clone(),
            mixed_port: input.mixed_port,
            default_interface: input.default_interface.clone(),
            secondary_nic_subnets: input.secondary_nic_subnets.clone(),
            tproxy_listen: input.tproxy_listen.clone(),
            tproxy_port: input.tproxy_port,
            router_tun_stack: input.router_tun_stack.clone(),
            dns_listen: input.dns_listen.clone(),
            dns_port: input.dns_port,
            default_mark: input.default_mark,
            clash_api_port: input.clash_api_port,
            clash_api_secret: input.clash_api_secret.clone(),
            enable_tun: input.enable_tun,
            tun_stack: input.tun_stack.clone(),
            multi_nic: input.multi_nic,
            android_mode: input.android_mode,
            protect_path: input.protect_path.clone(),
            android_native_tun: input.android_native_tun,
            android_tun_mtu: input.android_tun_mtu,
            android_app_packages: app_packages.clone(),
            xray_bridge_ports: bridge_ports,
            xray_bridge_username: if xray_specs.is_empty() {
                String::new()
            } else {
                xray_bridge_user
            },
            xray_bridge_password: if xray_specs.is_empty() {
                String::new()
            } else {
                xray_bridge_pass
            },
            include_naive,
            cache_file_path: cache_db_path.to_string_lossy().into_owned(),
            high_latency_ms: input.high_latency_ms,
            health_priority_rule: input.health_priority_rule.clone(),
            probe_url: input.probe_url.clone(),
            connect_timeout_seconds: input.connect_timeout_seconds,
            resolved_node_ips: input.resolved_node_ips.clone(),
            tailscale: input.tailscale.clone(),
            tailscale_state_dir: input.tailscale_state_dir.clone(),
            system_tailscale: input.system_tailscale.clone(),
            system_zerotier: input.system_zerotier.clone(),
            tun_exclude_interfaces: input.tun_exclude_interfaces.clone(),
            supports_native_load_balance,
            supports_native_load_balance_v2,
            ..Default::default()
        })
        .map_err(|e| {
            let msg = self.redact_string(&e);
            self.set_last_error(&msg);
            msg
        })?;

        let sb_work_dir_buf = self.effective_work_dir();
        let sb_work_dir = sb_work_dir_buf.to_string_lossy().into_owned();
        let sb_cfg_path_buf = self.work_dir.join("sing-box.json");
        fileutil::write_private(&sb_cfg_path_buf, &compiled.raw).map_err(|e| e.to_string())?;
        let sb_cfg_path = sb_cfg_path_buf.to_string_lossy().into_owned();
        if let Err(e) = run_preflight(
            &sb_bin,
            &["check", "-D", &sb_work_dir, "-c", &sb_cfg_path],
            Some(&sb_work_dir_buf),
        )
        .await
        {
            let msg = self.redact_string(&format!("sing-box config check failed: {e}"));
            self.append_log("sing-box", "error", &msg);
            self.set_last_error(&msg);
            return Err(msg);
        }

        let (prev_tun, prev_apply, prev_sudo_pass) = {
            let st = self.state.read().unwrap();
            let pa = if st.running {
                st.last_apply_input.clone()
            } else {
                None
            };
            let ps = st.singbox_proc.as_ref().and_then(|p| p.sudo_pass.clone());
            (st.tun_enabled, pa, ps)
        };
        let cleanup_sudo = input
            .sudo_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .or(prev_sudo_pass.as_deref())
            .map(|b| b.as_slice())
            .unwrap_or(&[]);

        // Tear down existing cores cleanly before spawning new topology.
        self.stop_locked().await;
        if input.tailscale.as_ref().is_some_and(|t| t.enabled) {
            self.reset_tailscale_telemetry(&input.tailscale_status_path);
        } else {
            self.reset_tailscale_telemetry("");
        }

        if (input.enable_tun || prev_tun) && !input.android_mode {
            let _ = tun::cleanup_stale_routes(cleanup_sudo);
        }
        if !input.android_mode && (cfg!(target_os = "linux") || cfg!(target_os = "macos")) {
            cleanup_orphaned_core(&sb_cfg_path, cleanup_sudo);
            if !xray_cfg_path.is_empty() {
                cleanup_orphaned_core(&xray_cfg_path, cleanup_sudo);
            }
        }

        // Start Xray coprocessor if needed
        let mut x_guard = ManagedProcGuard::none();
        if !xray_specs.is_empty() {
            let x_res = if xray_use_sudo {
                let pw = input
                    .sudo_password
                    .as_ref()
                    .map(|p| p.as_slice())
                    .unwrap_or(&[]);
                self.spawn_with_sudo(
                    "xray",
                    &xray_bin,
                    &["run", "-config", &xray_cfg_path],
                    pw,
                    None,
                )
                .await
            } else {
                self.spawn_managed(
                    "xray",
                    &xray_bin,
                    &["run", "-config", &xray_cfg_path],
                    &[],
                    None,
                    None,
                )
                .await
            };
            let mut xp = match x_res {
                Ok(p) => p,
                Err(e) => {
                    let msg = self.redact_string(&format!("failed to start xray coprocessor: {e}"));
                    self.set_last_error(&msg);
                    if allow_rollback {
                        if let Some(prev) = prev_apply {
                            self.rollback_apply(prev).await;
                        }
                    }
                    return Err(msg);
                }
            };
            xp.cfg_path = xray_cfg_path.clone();
            x_guard = ManagedProcGuard::new(xp);
            for spec in &xray_specs {
                if let Err(e) = wait_port_or_exit(
                    spec.listen_port,
                    Duration::from_secs(3),
                    &mut x_guard.as_mut().unwrap().exited_rx,
                )
                .await
                {
                    x_guard.shutdown().await;
                    let msg = self.redact_string(&format!(
                        "xray coprocessor failed to become ready on port {}: {e}",
                        spec.listen_port
                    ));
                    self.append_log("xray", "error", &msg);
                    self.set_last_error(&msg);
                    if allow_rollback {
                        if let Some(prev) = prev_apply {
                            self.rollback_apply(prev).await;
                        }
                    }
                    return Err(msg);
                }
            }
            self.append_log(
                "system",
                "info",
                &format!(
                    "xray v26 coprocessor started for {} node(s)",
                    xray_specs.len()
                ),
            );
        }

        // Prepare sing-box env & optional Android inherited TUN FD=3
        let mut sb_extra_env: Vec<(String, String)> = Vec::new();
        let mut inherit_fd: Option<i32> = None;
        if input.android_mode {
            if !input.protect_path.trim().is_empty() {
                sb_extra_env.push((
                    "PRISMRAY_PROTECT_PATH".into(),
                    input.protect_path.trim().into(),
                ));
            }
            if !input.owner_path.trim().is_empty() {
                sb_extra_env.push(("PRISMRAY_OWNER_PATH".into(), input.owner_path.trim().into()));
            }
            if !input.android_netif_path.trim().is_empty() {
                sb_extra_env.push((
                    "PRISMRAY_ANDROID_NETIF_PATH".into(),
                    input.android_netif_path.trim().into(),
                ));
            }
            if input.android_native_tun && input.android_tun_fd >= 3 {
                inherit_fd = Some(input.android_tun_fd);
                sb_extra_env.push(("PRISMRAY_TUN_FD".into(), "3".into()));
            }
        }

        let use_sudo = input.enable_tun
            && !input.android_mode
            && (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
            && !tun::check_privilege(&sb_bin).ready_without_password
            && input.sudo_password.as_ref().is_some_and(|p| !p.is_empty());

        if !use_sudo {
            if let Err(e) = std::fs::OpenOptions::new().write(true).open(&cache_db_path) {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    let _ = std::fs::remove_file(&cache_db_path);
                }
            }
            if input.tailscale.as_ref().is_some_and(|t| t.enabled)
                && !input.tailscale_state_dir.trim().is_empty()
                && !cleanup_sudo.is_empty()
            {
                reclaim_dir_ownership_if_needed(
                    Path::new(input.tailscale_state_dir.trim()),
                    cleanup_sudo,
                );
            }
        } else {
            sb_extra_env.push((
                "PRISMRAY_CACHE_DB_PATH".into(),
                cache_db_path.to_string_lossy().into_owned(),
            ));
        }

        let mut core_ctrl_addr = String::new();
        let mut core_ctrl_token = String::new();
        let mut startup_files = Vec::new();
        let mut ts_status_token = String::new();
        let tailscale_enabled = input.tailscale.as_ref().is_some_and(|t| t.enabled);
        let need_core_ctrl = tailscale_enabled || !compiled.lb_native_selectors.is_empty();
        if tailscale_enabled {
            ts_status_token = random_hex_secret(16);
            self.register_literal_secret(&ts_status_token);
            if use_sudo {
                let tok_path = self
                    .work_dir
                    .join(format!(".ts-status-tok-{}", random_hex_secret(6)));
                if fileutil::write_private(&tok_path, ts_status_token.as_bytes()).is_ok() {
                    sb_extra_env.push((
                        "PRISMRAY_TAILSCALE_STATUS_TOKEN_FILE".into(),
                        tok_path.to_string_lossy().into_owned(),
                    ));
                    startup_files.push(StartupFile(tok_path));
                }
            } else {
                sb_extra_env.push((
                    "PRISMRAY_TAILSCALE_STATUS_TOKEN".into(),
                    ts_status_token.clone(),
                ));
            }
            if !input.tailscale_status_path.trim().is_empty() {
                sb_extra_env.push((
                    "PRISMRAY_TAILSCALE_STATUS_PATH".into(),
                    input.tailscale_status_path.trim().into(),
                ));
            }
            if !input.tailscale_state_dir.trim().is_empty() {
                sb_extra_env.push((
                    "PRISMRAY_TAILSCALE_STATE_DIR".into(),
                    input.tailscale_state_dir.trim().into(),
                ));
            }
        }
        if need_core_ctrl {
            if let Ok(ctrl_port) = free_port() {
                core_ctrl_addr = format!("127.0.0.1:{ctrl_port}");
                core_ctrl_token = random_hex_secret(32);
                self.register_literal_secret(&core_ctrl_token);
                sb_extra_env.push(("PRISMRAY_CORE_CTRL_ADDR".into(), core_ctrl_addr.clone()));
                if use_sudo {
                    let tok_path = self
                        .work_dir
                        .join(format!(".core-ctrl-{}", random_hex_secret(6)));
                    if fileutil::write_private(&tok_path, core_ctrl_token.as_bytes()).is_ok() {
                        sb_extra_env.push((
                            "PRISMRAY_CORE_CTRL_TOKEN_FILE".into(),
                            tok_path.to_string_lossy().into_owned(),
                        ));
                        startup_files.push(StartupFile(tok_path));
                    }
                } else {
                    sb_extra_env.push(("PRISMRAY_CORE_CTRL_TOKEN".into(), core_ctrl_token.clone()));
                }
            }
        }

        {
            let st = self.state.read().unwrap();
            if !st.core_mem_limit.is_empty() {
                sb_extra_env.push(("GOMEMLIMIT".into(), st.core_mem_limit.clone()));
            }
            if st.core_go_gc > 0 {
                sb_extra_env.push(("GOGC".into(), st.core_go_gc.to_string()));
            }
        }

        let boot_tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(8)));
        let sb_res = if use_sudo {
            let pw = input
                .sudo_password
                .as_ref()
                .map(|p| p.as_slice())
                .unwrap_or(&[]);
            if !sb_extra_env.is_empty() {
                let mut sudo_args: Vec<String> = sb_extra_env
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                sudo_args.push(sb_bin.clone());
                sudo_args.push("run".into());
                sudo_args.push("-D".into());
                sudo_args.push(sb_work_dir.clone());
                sudo_args.push("-c".into());
                sudo_args.push(sb_cfg_path.clone());
                let refs: Vec<&str> = sudo_args.iter().map(String::as_str).collect();
                self.spawn_with_sudo(
                    "sing-box",
                    "/usr/bin/env",
                    &refs,
                    pw,
                    Some(Arc::clone(&boot_tail)),
                )
                .await
            } else {
                self.spawn_with_sudo(
                    "sing-box",
                    &sb_bin,
                    &["run", "-D", &sb_work_dir, "-c", &sb_cfg_path],
                    pw,
                    Some(Arc::clone(&boot_tail)),
                )
                .await
            }
        } else {
            self.spawn_managed(
                "sing-box",
                &sb_bin,
                &["run", "-D", &sb_work_dir, "-c", &sb_cfg_path],
                &sb_extra_env,
                inherit_fd,
                Some(Arc::clone(&boot_tail)),
            )
            .await
        };

        let mut sb_proc = match sb_res {
            Ok(p) => p,
            Err(e) => {
                drop(startup_files);
                x_guard.shutdown().await;
                let msg = self.redact_string(&format!("failed to start sing-box: {e}"));
                self.set_last_error(&msg);
                if allow_rollback {
                    if let Some(prev) = prev_apply {
                        self.rollback_apply(prev).await;
                    }
                }
                return Err(msg);
            }
        };
        sb_proc.cfg_path = sb_cfg_path;
        let mut sb_guard = ManagedProcGuard::new(sb_proc);

        let clash_client = ClashClient::new(
            &format!("127.0.0.1:{}", input.clash_api_port),
            &input.clash_api_secret,
        );
        if let Err(e) = wait_clash_ready(
            &clash_client,
            self.ready_timeout,
            &mut sb_guard.as_mut().unwrap().exited_rx,
        )
        .await
        {
            drop(startup_files);
            sb_guard.shutdown().await;
            x_guard.shutdown().await;
            let detail = {
                let q = boot_tail.lock().unwrap();
                let joined: Vec<&str> = q.iter().map(String::as_str).collect();
                self.redact_string(&joined.join(" | "))
            };
            let mut msg = self.redact_string(&format!("sing-box failed to start: {e}"));
            if !detail.is_empty() {
                msg = format!("{msg} ({detail})");
            }
            self.append_log("sing-box", "error", &msg);
            self.set_last_error(&msg);
            if allow_rollback {
                if let Some(prev) = prev_apply {
                    self.rollback_apply(prev).await;
                }
            }
            return Err(msg);
        }
        drop(startup_files);

        let mut sel_map = HashMap::new();
        for g in &input.groups {
            let target = desired_group_target_tag(
                g,
                &compiled.scoped_tags,
                &compiled.included_tags,
                &input.health_priority_rule,
            );
            if !target.is_empty() {
                sel_map.insert(g.id.clone(), target);
            }
        }

        // Guard against stale cache.db resurrecting clash_mode, block-out, or old selections
        // across proxy, group-<id>, and prismray-shard-<i>-<id> selectors.
        // Track confirmed vs drifted state so failed syncs are never published as active and
        // are automatically reconciled on subsequent ticks or hot-switches (R6).
        let desired_clash_mode = match input.routing.mode.trim().to_ascii_lowercase().as_str() {
            "direct" => "Direct",
            "global" => "Global",
            _ => "Rule",
        };
        let sync = Self::sync_startup_selectors(
            &clash_client,
            desired_clash_mode,
            &compiled.active_tag,
            &sel_map,
            &compiled.lb_shard_targets,
        )
        .await;
        if sync.drift_pending {
            self.append_log(
                "system",
                "warn",
                &format!(
                    "启动时部分选择器或路由模式同步未确认（{}），后台将自动重试对齐",
                    sync.errors.join("; ")
                ),
            );
        }

        // No suspension point between disarming the guards and publication.
        let sb_proc = sb_guard.release().unwrap();
        let x_proc = x_guard.release();
        let sb_watch = sb_proc.clone();
        let x_watch = x_proc.clone();
        {
            let mut st = self.state.write().unwrap();
            st.singbox_proc = Some(sb_proc);
            st.xray_expected = x_proc.is_some();
            st.xray_proc = x_proc;
            st.running = true;
            st.stopping = false;
            st.started_at = Some(Instant::now());
            st.topology_hash = topo_hash;
            st.scoped_tags = Arc::new(compiled.scoped_tags);
            st.included_tags = compiled.included_tags;
            st.group_selections = sync.confirmed_group_selections;
            st.desired_group_selections = sel_map;
            st.desired_clash_mode = desired_clash_mode.to_string();
            st.clash_mode_synced = sync.mode_synced;
            st.desired_active_tag = compiled.active_tag.clone();
            st.active_tag_synced = sync.active_tag_synced;
            st.selector_drift_pending = sync.drift_pending;
            let mut desired_shards = HashMap::new();
            for (gid, targets) in &compiled.lb_shard_targets {
                for (i, member_tag) in targets.iter().enumerate() {
                    desired_shards.insert(lb_shard_selector_tag(gid, i), member_tag.clone());
                }
            }
            st.lb_shard_targets = compiled.lb_shard_targets;
            st.desired_lb_shard_selections = desired_shards;
            st.lb_shard_selections = sync.confirmed_lb_shard_selections;
            st.lb_native_selectors = compiled.lb_native_selectors;
            st.active_node_id = input.active_node_id.clone();
            st.active_group_id = input.active_group_id.clone();
            st.active_tag = sync.confirmed_active_tag;
            st.tun_enabled = input.enable_tun;
            st.android_mode = input.android_mode;
            st.mixed_port = input.mixed_port;
            st.app_packages = app_packages;
            st.clash_api_port = input.clash_api_port;
            st.clash_api_secret = input.clash_api_secret.clone();
            st.clash = Some(clash_client);
            st.core_ctrl_addr = core_ctrl_addr;
            st.core_ctrl_token = core_ctrl_token;
            st.tailscale_status_token = ts_status_token;
            st.skipped_naive = compiled.skipped_naive;
            st.resolved_sb = sb_bin;
            st.resolved_xray = xray_bin;
            st.last_apply_input = Some(input.clone());
            st.last_error.clear();
        }

        self.invalidate_group_selections_cache();
        self.invalidate_lb_pool_cache();
        self.watch_exit(sb_watch, "sing-box");
        if let Some(xw) = x_watch {
            self.watch_exit(xw, "xray");
        }

        self.append_log(
            "system",
            "info",
            &format!(
                "sing-box active (tag={}, tun={}, mixed={})",
                compiled.active_tag, input.enable_tun, input.mixed_port
            ),
        );
        Ok(self.status())
    }

    async fn rollback_apply(self: &Arc<Self>, prev: ApplyInput) {
        self.append_log(
            "system",
            "warn",
            "新配置启动失败，正在自动回滚并恢复先前运行中的核心配置",
        );
        let fut = Box::pin(self.apply_locked(prev, false));
        match tokio::time::timeout(Duration::from_secs(12), fut).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                self.append_log("system", "error", &format!("自动回滚启动先前配置失败: {e}"))
            }
            Err(_) => self.append_log("system", "error", "自动回滚启动先前配置超时"),
        }
    }

    async fn try_hot_switch(&self, input: &ApplyInput, new_topo_hash: &str) -> bool {
        let (
            running,
            prev_hash,
            scoped_tags,
            included,
            clash,
            sb_alive,
            x_alive,
            prev_selections,
            lb_shards_snapshot,
            drift_pending,
            clash_mode_synced,
            desired_clash_mode,
        ) = {
            let st = self.state.read().unwrap();
            (
                st.running,
                st.topology_hash.clone(),
                Arc::clone(&st.scoped_tags),
                st.included_tags.clone(),
                st.clash.clone(),
                st.singbox_proc.as_ref().is_some_and(ManagedProc::is_alive),
                if st.xray_expected {
                    st.xray_proc.as_ref().is_some_and(ManagedProc::is_alive)
                } else {
                    st.xray_proc
                        .as_ref()
                        .map(ManagedProc::is_alive)
                        .unwrap_or(true)
                },
                st.group_selections.clone(),
                st.lb_shard_targets.clone(),
                st.selector_drift_pending,
                st.clash_mode_synced,
                st.desired_clash_mode.clone(),
            )
        };
        if !running || prev_hash != new_topo_hash || !sb_alive || !x_alive {
            return false;
        }
        let Some(clash) = clash else {
            return false;
        };

        if !clash_mode_synced
            && !desired_clash_mode.is_empty()
            && clash
                .set_mode(&desired_clash_mode, Duration::from_secs(3))
                .await
                .is_err()
        {
            return false;
        }

        let target_tag = if !input.active_group_id.is_empty()
            && included.contains(&group_tag(&input.active_group_id))
        {
            group_tag(&input.active_group_id)
        } else if !input.active_node_id.is_empty()
            && included.contains(&node_tag(&input.active_node_id))
        {
            node_tag(&input.active_node_id)
        } else {
            return false;
        };

        let mut next_selections = HashMap::new();
        for g in &input.groups {
            let desired =
                desired_group_target_tag(g, &scoped_tags, &included, &input.health_priority_rule);
            if desired.is_empty() {
                continue;
            }
            next_selections.insert(g.id.clone(), desired.clone());
            if !drift_pending
                && prev_selections.get(&g.id).map(String::as_str) == Some(desired.as_str())
            {
                continue;
            }
            let gtag = group_tag(&g.id);
            if !included.contains(&gtag) || !included.contains(&desired) {
                continue;
            }
            if clash
                .select_proxy(&gtag, &desired, Duration::from_secs(3))
                .await
                .is_err()
            {
                return false;
            }
        }
        let mut next_shard_selections = HashMap::new();
        for (gid, targets) in &lb_shards_snapshot {
            for (i, member_tag) in targets.iter().enumerate() {
                let sel_tag = lb_shard_selector_tag(gid, i);
                if included.contains(&sel_tag) && included.contains(member_tag) {
                    if clash
                        .select_proxy(&sel_tag, member_tag, Duration::from_secs(3))
                        .await
                        .is_err()
                    {
                        return false;
                    }
                    next_shard_selections.insert(sel_tag, member_tag.clone());
                }
            }
        }
        if clash
            .select_proxy("proxy", &target_tag, Duration::from_secs(3))
            .await
            .is_err()
        {
            return false;
        }

        {
            let mut st = self.state.write().unwrap();
            st.active_node_id = input.active_node_id.clone();
            st.active_group_id = input.active_group_id.clone();
            st.active_tag = target_tag.clone();
            st.desired_active_tag = target_tag.clone();
            st.active_tag_synced = true;
            st.clash_mode_synced = true;
            st.selector_drift_pending = false;
            st.group_selections = next_selections.clone();
            st.desired_group_selections = next_selections;
            st.lb_shard_selections = next_shard_selections.clone();
            st.desired_lb_shard_selections = next_shard_selections;
            st.last_error.clear();
        }
        self.invalidate_group_selections_cache();
        self.append_log(
            "system",
            "info",
            &format!(
                "hot-switched active outbound to {target_tag} via Clash API without restarting TUN"
            ),
        );
        true
    }

    pub async fn hot_switch(&self, selector_tag: &str, target_tag: &str) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let (running, clash, included) = {
            let st = self.state.read().unwrap();
            (st.running, st.clash.clone(), st.included_tags.clone())
        };
        let clash = clash
            .filter(|_| running)
            .ok_or("proxy core is not running")?;
        if !included.contains(selector_tag) || !included.contains(target_tag) {
            return Err(format!(
                "selector {selector_tag:?} or target {target_tag:?} not loaded in active topology"
            ));
        }
        if let Err(err) = clash
            .select_proxy(selector_tag, target_tag, Duration::from_secs(5))
            .await
        {
            let mut st = self.state.write().unwrap();
            if selector_tag == "proxy" {
                st.desired_active_tag = target_tag.to_string();
                st.active_tag_synced = false;
                st.selector_drift_pending = true;
            } else if let Some(gid) = selector_tag.strip_prefix("group-") {
                st.desired_group_selections
                    .insert(gid.to_string(), target_tag.to_string());
                st.selector_drift_pending = true;
            }
            return Err(err);
        }

        let mut st = self.state.write().unwrap();
        if selector_tag == "proxy" {
            st.active_tag = target_tag.to_string();
            st.desired_active_tag = target_tag.to_string();
            st.active_tag_synced = true;
            if let Some(nid) = target_tag.strip_prefix("node-") {
                st.active_node_id = nid.to_string();
                st.active_group_id.clear();
            } else if let Some(gid) = target_tag.strip_prefix("group-") {
                st.active_group_id = gid.to_string();
                st.active_node_id.clear();
            }
        } else if let Some(gid) = selector_tag.strip_prefix("group-") {
            st.group_selections
                .insert(gid.to_string(), target_tag.to_string());
            st.desired_group_selections
                .insert(gid.to_string(), target_tag.to_string());
        }
        refresh_selector_drift_flag(&mut st);
        drop(st);
        self.invalidate_group_selections_cache();
        Ok(())
    }

    pub async fn probe_group_delay(
        &self,
        group_tag_str: &str,
        test_url: &str,
        timeout_ms: i32,
    ) -> Result<HashMap<String, i32>, String> {
        let (running, clash, has_tag) = {
            let st = self.state.read().unwrap();
            (
                st.running,
                st.clash.clone(),
                st.included_tags.contains(group_tag_str),
            )
        };
        let clash = clash
            .filter(|_| running)
            .ok_or("proxy core is not running")?;
        if !has_tag {
            return Err(format!(
                "group {group_tag_str:?} not loaded in active topology"
            ));
        }
        clash
            .probe_group_delay(group_tag_str, test_url, timeout_ms)
            .await
    }

    pub async fn probe_proxy_delay(
        &self,
        tag: &str,
        test_url: &str,
        timeout_ms: i32,
    ) -> Result<i32, String> {
        let (running, clash, has_tag) = {
            let st = self.state.read().unwrap();
            (st.running, st.clash.clone(), st.included_tags.contains(tag))
        };
        let clash = clash
            .filter(|_| running)
            .ok_or("proxy core is not running")?;
        if !has_tag {
            return Err(format!("proxy {tag:?} not loaded in active topology"));
        }
        clash.probe_delay(tag, test_url, timeout_ms).await
    }

    pub fn live_lb_shard_targets(&self, group_id: &str) -> Vec<String> {
        let st = self.state.read().unwrap();
        if !st.running {
            return Vec::new();
        }
        st.lb_shard_targets
            .get(group_id.trim())
            .cloned()
            .unwrap_or_default()
    }

    pub async fn set_lb_shards_direct(&self, group_id: &str) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let gid = group_id.trim();
        if gid.is_empty() {
            return Ok(());
        }
        let (clash, included, targets, native_lb) = {
            let st = self.state.read().unwrap();
            if !st.running {
                return Err("proxy core is not running".into());
            }
            (
                st.clash.clone(),
                st.included_tags.clone(),
                st.lb_shard_targets.get(gid).cloned().unwrap_or_default(),
                st.lb_native_selectors.get(gid).cloned(),
            )
        };
        let Some(clash) = clash else {
            return Err("clash api client unavailable".into());
        };
        let mut errs: Vec<String> = Vec::new();
        if native_lb.is_some() {
            let gtag = group_tag(gid);
            if included.contains(&gtag) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_group_selections
                        .insert(gid.to_string(), "direct".to_string());
                }
                match clash
                    .select_proxy(&gtag, "direct", Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.group_selections
                            .insert(gid.to_string(), "direct".to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{gtag}->direct: {e}"));
                    }
                }
            }
        }
        for i in 0..targets.len() {
            let sel_tag = lb_shard_selector_tag(gid, i);
            if included.contains(&sel_tag) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_lb_shard_selections
                        .insert(sel_tag.clone(), "direct".to_string());
                }
                match clash
                    .select_proxy(&sel_tag, "direct", Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.lb_shard_selections.insert(sel_tag, "direct".to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{sel_tag}->direct: {e}"));
                    }
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            let mut st = self.state.write().unwrap();
            refresh_selector_drift_flag(&mut st);
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn set_lb_shards_blocked(&self, group_id: &str, blocked: bool) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let gid = group_id.trim();
        if gid.is_empty() {
            return Ok(());
        }
        let (clash, included, targets, native_lb) = {
            let st = self.state.read().unwrap();
            if !st.running {
                return Err("proxy core is not running".into());
            }
            (
                st.clash.clone(),
                st.included_tags.clone(),
                st.lb_shard_targets.get(gid).cloned().unwrap_or_default(),
                st.lb_native_selectors.get(gid).cloned(),
            )
        };
        let Some(clash) = clash else {
            return Err("clash api client unavailable".into());
        };
        let mut errs: Vec<String> = Vec::new();
        if let Some(lb_tag) = native_lb {
            let gtag = group_tag(gid);
            let desired = if blocked {
                BLOCK_OUTBOUND_TAG
            } else {
                lb_tag.as_str()
            };
            if included.contains(&gtag) && included.contains(desired) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_group_selections
                        .insert(gid.to_string(), desired.to_string());
                }
                match clash
                    .select_proxy(&gtag, desired, Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.group_selections
                            .insert(gid.to_string(), desired.to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{gtag}->{desired}: {e}"));
                    }
                }
            }
        }
        for (i, member_tag) in targets.iter().enumerate() {
            let sel_tag = lb_shard_selector_tag(gid, i);
            let desired = if blocked {
                BLOCK_OUTBOUND_TAG
            } else {
                member_tag.as_str()
            };
            if included.contains(&sel_tag) && included.contains(desired) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_lb_shard_selections
                        .insert(sel_tag.clone(), desired.to_string());
                }
                match clash
                    .select_proxy(&sel_tag, desired, Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.lb_shard_selections.insert(sel_tag, desired.to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{sel_tag}->{desired}: {e}"));
                    }
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            let mut st = self.state.write().unwrap();
            refresh_selector_drift_flag(&mut st);
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn block_all_lb_shards(&self) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let (clash, included, snapshot, native_snapshot) = {
            let st = self.state.read().unwrap();
            if !st.running {
                return Err("proxy core is not running".into());
            }
            (
                st.clash.clone(),
                st.included_tags.clone(),
                st.lb_shard_targets.clone(),
                st.lb_native_selectors.clone(),
            )
        };
        let Some(clash) = clash else {
            return Err("clash api client unavailable".into());
        };
        let mut errs: Vec<String> = Vec::new();
        for gid in native_snapshot.keys() {
            let gtag = group_tag(gid);
            if included.contains(&gtag) && included.contains(BLOCK_OUTBOUND_TAG) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_group_selections
                        .insert(gid.clone(), BLOCK_OUTBOUND_TAG.to_string());
                }
                match clash
                    .select_proxy(&gtag, BLOCK_OUTBOUND_TAG, Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.group_selections
                            .insert(gid.clone(), BLOCK_OUTBOUND_TAG.to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{gtag}->{BLOCK_OUTBOUND_TAG}: {e}"));
                    }
                }
            }
        }
        for (gid, targets) in snapshot {
            for i in 0..targets.len() {
                let sel_tag = lb_shard_selector_tag(&gid, i);
                if included.contains(&sel_tag) && included.contains(BLOCK_OUTBOUND_TAG) {
                    {
                        let mut st = self.state.write().unwrap();
                        st.desired_lb_shard_selections
                            .insert(sel_tag.clone(), BLOCK_OUTBOUND_TAG.to_string());
                    }
                    match clash
                        .select_proxy(&sel_tag, BLOCK_OUTBOUND_TAG, Duration::from_secs(3))
                        .await
                    {
                        Ok(()) => {
                            let mut st = self.state.write().unwrap();
                            st.lb_shard_selections
                                .insert(sel_tag, BLOCK_OUTBOUND_TAG.to_string());
                        }
                        Err(e) => {
                            self.state.write().unwrap().selector_drift_pending = true;
                            errs.push(format!("{sel_tag}->{BLOCK_OUTBOUND_TAG}: {e}"));
                        }
                    }
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            let mut st = self.state.write().unwrap();
            refresh_selector_drift_flag(&mut st);
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn restore_all_lb_shards(&self) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let (clash, included, snapshot, native_snapshot) = {
            let st = self.state.read().unwrap();
            if !st.running {
                return Err("proxy core is not running".into());
            }
            (
                st.clash.clone(),
                st.included_tags.clone(),
                st.lb_shard_targets.clone(),
                st.lb_native_selectors.clone(),
            )
        };
        let Some(clash) = clash else {
            return Err("clash api client unavailable".into());
        };
        let mut errs: Vec<String> = Vec::new();
        for (gid, lb_tag) in native_snapshot {
            let gtag = group_tag(&gid);
            if included.contains(&gtag) && included.contains(&lb_tag) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_group_selections
                        .insert(gid.clone(), lb_tag.clone());
                }
                match clash
                    .select_proxy(&gtag, &lb_tag, Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.group_selections.insert(gid, lb_tag);
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{gtag}->{lb_tag}: {e}"));
                    }
                }
            }
        }
        for (gid, targets) in snapshot {
            for (i, member_tag) in targets.iter().enumerate() {
                let sel_tag = lb_shard_selector_tag(&gid, i);
                if included.contains(&sel_tag) && included.contains(member_tag) {
                    {
                        let mut st = self.state.write().unwrap();
                        st.desired_lb_shard_selections
                            .insert(sel_tag.clone(), member_tag.clone());
                    }
                    match clash
                        .select_proxy(&sel_tag, member_tag, Duration::from_secs(3))
                        .await
                    {
                        Ok(()) => {
                            let mut st = self.state.write().unwrap();
                            st.lb_shard_selections.insert(sel_tag, member_tag.clone());
                        }
                        Err(e) => {
                            self.state.write().unwrap().selector_drift_pending = true;
                            errs.push(format!("{sel_tag}->{member_tag}: {e}"));
                        }
                    }
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            let mut st = self.state.write().unwrap();
            refresh_selector_drift_flag(&mut st);
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn direct_all_lb_shards(&self) -> Result<(), String> {
        let _guard = self.op_mu.lock().await;
        let (clash, included, snapshot, native_snapshot) = {
            let st = self.state.read().unwrap();
            if !st.running {
                return Err("proxy core is not running".into());
            }
            (
                st.clash.clone(),
                st.included_tags.clone(),
                st.lb_shard_targets.clone(),
                st.lb_native_selectors.clone(),
            )
        };
        let Some(clash) = clash else {
            return Err("clash api client unavailable".into());
        };
        let mut errs: Vec<String> = Vec::new();
        for gid in native_snapshot.keys() {
            let gtag = group_tag(gid);
            if included.contains(&gtag) {
                {
                    let mut st = self.state.write().unwrap();
                    st.desired_group_selections
                        .insert(gid.clone(), "direct".to_string());
                }
                match clash
                    .select_proxy(&gtag, "direct", Duration::from_secs(3))
                    .await
                {
                    Ok(()) => {
                        let mut st = self.state.write().unwrap();
                        st.group_selections
                            .insert(gid.clone(), "direct".to_string());
                    }
                    Err(e) => {
                        self.state.write().unwrap().selector_drift_pending = true;
                        errs.push(format!("{gtag}->direct: {e}"));
                    }
                }
            }
        }
        for (gid, targets) in snapshot {
            for i in 0..targets.len() {
                let sel_tag = lb_shard_selector_tag(&gid, i);
                if included.contains(&sel_tag) {
                    {
                        let mut st = self.state.write().unwrap();
                        st.desired_lb_shard_selections
                            .insert(sel_tag.clone(), "direct".to_string());
                    }
                    match clash
                        .select_proxy(&sel_tag, "direct", Duration::from_secs(3))
                        .await
                    {
                        Ok(()) => {
                            let mut st = self.state.write().unwrap();
                            st.lb_shard_selections.insert(sel_tag, "direct".to_string());
                        }
                        Err(e) => {
                            self.state.write().unwrap().selector_drift_pending = true;
                            errs.push(format!("{sel_tag}->direct: {e}"));
                        }
                    }
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            let mut st = self.state.write().unwrap();
            refresh_selector_drift_flag(&mut st);
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub fn has_selector_drift(&self) -> bool {
        let st = self.state.read().unwrap();
        st.running && (st.selector_drift_pending || !st.clash_mode_synced || !st.active_tag_synced)
    }

    pub async fn reconcile_selector_drift(&self) -> Result<(), String> {
        let Ok(_guard) = self.op_mu.try_lock() else {
            return Ok(());
        };
        let (
            running,
            clash,
            included,
            desired_mode,
            desired_active,
            desired_groups,
            desired_shards,
        ) = {
            let st = self.state.read().unwrap();
            (
                st.running,
                st.clash.clone(),
                st.included_tags.clone(),
                st.desired_clash_mode.clone(),
                st.desired_active_tag.clone(),
                st.desired_group_selections.clone(),
                st.desired_lb_shard_selections.clone(),
            )
        };
        let Some(clash) = clash.filter(|_| running) else {
            return Ok(());
        };
        let mut errs: Vec<String> = Vec::new();
        let mut mode_ok = true;
        if !desired_mode.is_empty() {
            let live_mode = clash.get_mode(Duration::from_secs(2)).await.ok();
            if live_mode.as_deref() != Some(desired_mode.as_str()) {
                if let Err(e) = clash.set_mode(&desired_mode, Duration::from_secs(3)).await {
                    mode_ok = false;
                    errs.push(format!("mode->{desired_mode}: {e}"));
                }
            }
        }

        let mut active_ok = desired_active.is_empty();
        let mut confirmed_active = String::new();
        let mut confirmed_groups = HashMap::new();
        let mut confirmed_shards = HashMap::new();
        match clash.get_proxies(Duration::from_secs(3)).await {
            Ok(p_resp) => {
                if !desired_active.is_empty() {
                    let live_now = p_resp
                        .proxies
                        .get("proxy")
                        .map(|p| p.now.clone())
                        .unwrap_or_default();
                    if live_now == desired_active {
                        active_ok = true;
                        confirmed_active = desired_active.clone();
                    } else if included.contains(&desired_active) {
                        match clash
                            .select_proxy("proxy", &desired_active, Duration::from_secs(3))
                            .await
                        {
                            Ok(()) => {
                                active_ok = true;
                                confirmed_active = desired_active.clone();
                            }
                            Err(e) => {
                                confirmed_active = live_now;
                                errs.push(format!("proxy->{desired_active}: {e}"));
                            }
                        }
                    }
                }
                for (gid, desired_target) in &desired_groups {
                    let gtag = group_tag(gid);
                    if !included.contains(&gtag) || !included.contains(desired_target) {
                        continue;
                    }
                    let live_now = p_resp
                        .proxies
                        .get(&gtag)
                        .map(|p| p.now.clone())
                        .unwrap_or_default();
                    if live_now == *desired_target {
                        confirmed_groups.insert(gid.clone(), desired_target.clone());
                    } else {
                        match clash
                            .select_proxy(&gtag, desired_target, Duration::from_secs(3))
                            .await
                        {
                            Ok(()) => {
                                confirmed_groups.insert(gid.clone(), desired_target.clone());
                            }
                            Err(e) => {
                                if !live_now.is_empty() {
                                    confirmed_groups.insert(gid.clone(), live_now);
                                }
                                errs.push(format!("{gtag}->{desired_target}: {e}"));
                            }
                        }
                    }
                }
                for (sel_tag, desired_target) in &desired_shards {
                    if !included.contains(sel_tag) || !included.contains(desired_target) {
                        continue;
                    }
                    let live_now = p_resp
                        .proxies
                        .get(sel_tag)
                        .map(|p| p.now.clone())
                        .unwrap_or_default();
                    if live_now == *desired_target {
                        confirmed_shards.insert(sel_tag.clone(), desired_target.clone());
                    } else {
                        match clash
                            .select_proxy(sel_tag, desired_target, Duration::from_secs(3))
                            .await
                        {
                            Ok(()) => {
                                confirmed_shards.insert(sel_tag.clone(), desired_target.clone());
                            }
                            Err(e) => {
                                if !live_now.is_empty() {
                                    confirmed_shards.insert(sel_tag.clone(), live_now);
                                }
                                errs.push(format!("{sel_tag}->{desired_target}: {e}"));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                errs.push(format!("get_proxies: {e}"));
            }
        }

        let drift_still_pending = !errs.is_empty() || !mode_ok || !active_ok;
        {
            let mut st = self.state.write().unwrap();
            if st.running {
                st.clash_mode_synced = mode_ok;
                st.active_tag_synced = active_ok;
                if !confirmed_active.is_empty() {
                    st.active_tag = confirmed_active;
                }
                for (gid, sel) in confirmed_groups {
                    st.group_selections.insert(gid, sel);
                }
                for (sel_tag, target) in confirmed_shards {
                    st.lb_shard_selections.insert(sel_tag, target);
                }
                if drift_still_pending {
                    st.selector_drift_pending = true;
                } else {
                    refresh_selector_drift_flag(&mut st);
                }
            }
        }
        self.invalidate_group_selections_cache();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn close_connections_for_tag(&self, outbound_tag: &str) {
        let target = outbound_tag.trim();
        if target.is_empty() {
            return;
        }
        let Some(clash) = self.clash_client() else {
            return;
        };
        let Ok(snap) = clash.get_connections(Duration::from_secs(2)).await else {
            return;
        };
        for conn in snap.connections {
            if conn.chains.iter().any(|c| c == target) {
                let _ = clash
                    .close_connection(&conn.id, Duration::from_secs(2))
                    .await;
            }
        }
    }

    pub fn invalidate_lb_pool_cache(&self) {
        if let Ok(mut g) = self.lb_pool_cache.lock() {
            *g = None;
        }
    }

    pub async fn refresh_native_lb(
        &self,
        lb_tag: Option<&str>,
        timeout: Duration,
    ) -> Result<HashMap<String, NativeLbPoolStatus>, String> {
        let (addr, token) = self.core_control_endpoint();
        if addr.is_empty() || token.is_empty() {
            return Err("core control endpoint unavailable".into());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        let url = format!("http://{addr}/load-balance/refresh");
        let body = serde_json::json!({ "tag": lb_tag.unwrap_or("") });
        let resp = client
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("core control refresh failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "core control refresh returned HTTP {}",
                resp.status()
            ));
        }
        let parsed = self.parse_lb_pool_response(resp).await?;
        self.invalidate_lb_pool_cache();
        Ok(parsed)
    }

    pub async fn native_lb_status(&self, timeout: Duration) -> HashMap<String, NativeLbPoolStatus> {
        if let Ok(g) = self.lb_pool_cache.lock() {
            if let Some((ts, ref cached)) = *g {
                if ts.elapsed() < Duration::from_millis(1500) {
                    return cached.clone();
                }
            }
        }
        let (addr, token) = self.core_control_endpoint();
        if addr.is_empty() || token.is_empty() {
            return HashMap::new();
        }
        let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()
        else {
            return HashMap::new();
        };
        let url = format!("http://{addr}/load-balance/status");
        let Ok(resp) = client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
        else {
            return HashMap::new();
        };
        if !resp.status().is_success() {
            return HashMap::new();
        }
        let parsed = self.parse_lb_pool_response(resp).await.unwrap_or_default();
        if let Ok(mut g) = self.lb_pool_cache.lock() {
            *g = Some((Instant::now(), parsed.clone()));
        }
        parsed
    }

    async fn parse_lb_pool_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<HashMap<String, NativeLbPoolStatus>, String> {
        #[derive(Deserialize, Default)]
        struct RawPool {
            #[serde(default)]
            strategy: String,
            #[serde(default)]
            max_nodes: i32,
            #[serde(default)]
            active: Vec<String>,
            #[serde(default)]
            reserve: Vec<String>,
            #[serde(default)]
            cooled: Vec<String>,
            #[serde(default)]
            failed: Vec<String>,
        }
        #[derive(Deserialize, Default)]
        struct RespDoc {
            #[serde(default)]
            groups: HashMap<String, RawPool>,
        }
        let mut doc: RespDoc = resp.json().await.map_err(|e| e.to_string())?;
        let st = self.state.read().unwrap();
        let strip_node = |tags: Vec<String>| -> Vec<String> {
            tags.into_iter()
                .map(|t| {
                    let tag = st.scoped_tags.original(&t);
                    tag.strip_prefix("node-").unwrap_or(tag).to_owned()
                })
                .filter(|s| !s.is_empty())
                .collect()
        };
        let mut out = HashMap::with_capacity(doc.groups.len());
        for (gid, tag) in &st.lb_native_selectors {
            let Some(pool) = doc.groups.remove(tag) else {
                continue;
            };
            out.insert(
                gid.to_string(),
                NativeLbPoolStatus {
                    strategy: pool.strategy,
                    max_nodes: pool.max_nodes,
                    active: strip_node(pool.active),
                    reserve: strip_node(pool.reserve),
                    cooled: strip_node(pool.cooled),
                    failed: strip_node(pool.failed),
                },
            );
        }
        Ok(out)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install_mock_running_state(
        &self,
        clash: ClashClient,
        active_tag: &str,
        included_tags: HashSet<String>,
        lb_native_selectors: HashMap<String, String>,
        desired_clash_mode: &str,
        desired_active_tag: &str,
        desired_group_selections: HashMap<String, String>,
        sync: StartupSelectorSync,
    ) {
        let mut st = self.state.write().unwrap();
        st.running = true;
        st.mock_running = true;
        st.clash = Some(clash);
        st.included_tags = included_tags;
        st.lb_native_selectors = lb_native_selectors;
        st.active_tag = if sync.confirmed_active_tag.is_empty() {
            active_tag.to_string()
        } else {
            sync.confirmed_active_tag
        };
        st.desired_active_tag = desired_active_tag.to_string();
        st.active_tag_synced = sync.active_tag_synced;
        st.desired_clash_mode = desired_clash_mode.to_string();
        st.clash_mode_synced = sync.mode_synced;
        st.group_selections = sync.confirmed_group_selections;
        st.desired_group_selections = desired_group_selections;
        st.selector_drift_pending = sync.drift_pending;
    }

    #[cfg(test)]
    pub(crate) async fn test_sync_startup_selectors(
        clash: &ClashClient,
        desired_clash_mode: &str,
        desired_active_tag: &str,
        desired_group_selections: &HashMap<String, String>,
        lb_shard_targets: &HashMap<String, Vec<String>>,
    ) -> StartupSelectorSync {
        Self::sync_startup_selectors(
            clash,
            desired_clash_mode,
            desired_active_tag,
            desired_group_selections,
            lb_shard_targets,
        )
        .await
    }

    async fn sync_startup_selectors(
        clash: &ClashClient,
        desired_clash_mode: &str,
        desired_active_tag: &str,
        desired_group_selections: &HashMap<String, String>,
        lb_shard_targets: &HashMap<String, Vec<String>>,
    ) -> StartupSelectorSync {
        let mut res = StartupSelectorSync {
            mode_synced: true,
            active_tag_synced: desired_active_tag.is_empty(),
            confirmed_active_tag: String::new(),
            confirmed_group_selections: HashMap::new(),
            confirmed_lb_shard_selections: HashMap::new(),
            drift_pending: false,
            errors: Vec::new(),
        };

        if let Err(e) = clash
            .set_mode(desired_clash_mode, Duration::from_secs(3))
            .await
        {
            res.mode_synced = false;
            res.drift_pending = true;
            res.errors.push(format!("mode->{desired_clash_mode}: {e}"));
        }

        match clash.get_proxies(Duration::from_secs(3)).await {
            Ok(p_resp) => {
                if !desired_active_tag.is_empty() {
                    match p_resp.proxies.get("proxy") {
                        Some(proxy_info) if proxy_info.now == desired_active_tag => {
                            res.active_tag_synced = true;
                            res.confirmed_active_tag = desired_active_tag.to_string();
                        }
                        Some(proxy_info) => {
                            match clash
                                .select_proxy("proxy", desired_active_tag, Duration::from_secs(3))
                                .await
                            {
                                Ok(()) => {
                                    res.active_tag_synced = true;
                                    res.confirmed_active_tag = desired_active_tag.to_string();
                                }
                                Err(e) => {
                                    res.active_tag_synced = false;
                                    res.confirmed_active_tag = proxy_info.now.clone();
                                    res.drift_pending = true;
                                    res.errors.push(format!("proxy->{desired_active_tag}: {e}"));
                                }
                            }
                        }
                        None => {
                            res.active_tag_synced = true;
                            res.confirmed_active_tag = desired_active_tag.to_string();
                        }
                    }
                }
                for (gid, desired_target) in desired_group_selections {
                    let gtag = group_tag(gid);
                    match p_resp.proxies.get(&gtag) {
                        Some(g_info) if g_info.now == *desired_target => {
                            res.confirmed_group_selections
                                .insert(gid.clone(), desired_target.clone());
                        }
                        Some(g_info) => {
                            match clash
                                .select_proxy(&gtag, desired_target, Duration::from_secs(3))
                                .await
                            {
                                Ok(()) => {
                                    res.confirmed_group_selections
                                        .insert(gid.clone(), desired_target.clone());
                                }
                                Err(e) => {
                                    if !g_info.now.is_empty() {
                                        res.confirmed_group_selections
                                            .insert(gid.clone(), g_info.now.clone());
                                    }
                                    res.drift_pending = true;
                                    res.errors.push(format!("{gtag}->{desired_target}: {e}"));
                                }
                            }
                        }
                        None => {
                            res.confirmed_group_selections
                                .insert(gid.clone(), desired_target.clone());
                        }
                    }
                }
                for (gid, targets) in lb_shard_targets {
                    for (i, member_tag) in targets.iter().enumerate() {
                        let sel_tag = lb_shard_selector_tag(gid, i);
                        match p_resp.proxies.get(&sel_tag) {
                            Some(s_info) if s_info.now == *member_tag => {
                                res.confirmed_lb_shard_selections
                                    .insert(sel_tag, member_tag.clone());
                            }
                            Some(s_info) if !s_info.now.is_empty() => {
                                match clash
                                    .select_proxy(&sel_tag, member_tag, Duration::from_secs(3))
                                    .await
                                {
                                    Ok(()) => {
                                        res.confirmed_lb_shard_selections
                                            .insert(sel_tag, member_tag.clone());
                                    }
                                    Err(e) => {
                                        res.confirmed_lb_shard_selections
                                            .insert(sel_tag.clone(), s_info.now.clone());
                                        res.drift_pending = true;
                                        res.errors.push(format!("{sel_tag}->{member_tag}: {e}"));
                                    }
                                }
                            }
                            _ => {
                                res.confirmed_lb_shard_selections
                                    .insert(sel_tag, member_tag.clone());
                            }
                        }
                    }
                }
            }
            Err(e) => {
                res.active_tag_synced = false;
                res.drift_pending = true;
                res.errors.push(format!("get_proxies: {e}"));
            }
        }
        res
    }

    pub async fn resolve_live_group_selection(&self, group_tag_str: &str) -> String {
        let Some(client) = self.clash_client() else {
            return String::new();
        };
        let trimmed = group_tag_str.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let Ok(res) = client.get_proxies(Duration::from_millis(400)).await else {
            return String::new();
        };
        let mut curr = trimmed.to_string();
        let mut seen = HashSet::new();
        for _ in 0..6 {
            if !seen.insert(curr.clone()) {
                break;
            }
            match res.proxies.get(&curr) {
                Some(info) if !info.now.trim().is_empty() => curr = info.now.trim().to_string(),
                _ => break,
            }
        }
        if curr == trimmed {
            String::new()
        } else {
            curr
        }
    }

    pub fn invalidate_group_selections_cache(&self) {
        if let Ok(mut g) = self.group_sel_cache.lock() {
            *g = None;
        }
    }

    pub async fn resolve_all_group_selections(&self) -> HashMap<String, String> {
        if let Ok(g) = self.group_sel_cache.lock() {
            if let Some((ts, ref cached)) = *g {
                if ts.elapsed() < Duration::from_millis(1500) {
                    return cached.clone();
                }
            }
        }
        let mut out = HashMap::new();
        let Some(client) = self.clash_client() else {
            return out;
        };
        let Ok(res) = client.get_proxies(Duration::from_millis(450)).await else {
            return out;
        };
        for tag in res.proxies.keys() {
            if !tag.starts_with("group-") || self.is_scoped_tag(tag) {
                continue;
            }
            let mut curr = tag.clone();
            let mut seen = HashSet::new();
            for _ in 0..6 {
                if !seen.insert(curr.clone()) {
                    break;
                }
                match res.proxies.get(&curr) {
                    Some(info) if !info.now.trim().is_empty() => curr = info.now.trim().to_string(),
                    _ => break,
                }
            }
            if curr.starts_with("node-") {
                let nid = self.base_node_id(&curr);
                if !nid.is_empty() {
                    out.insert(tag.strip_prefix("group-").unwrap().to_string(), nid);
                }
            }
        }
        if let Ok(mut g) = self.group_sel_cache.lock() {
            *g = Some((Instant::now(), out.clone()));
        }
        out
    }

    pub fn notify_android_network_changed(&self) {
        #[cfg(unix)]
        {
            let st = self.state.read().unwrap();
            if st.android_mode {
                if let Some(ref proc) = st.singbox_proc {
                    if proc.pid > 1 {
                        unsafe {
                            libc::kill(proc.pid as libc::pid_t, libc::SIGUSR1);
                        }
                    }
                }
            }
        }
    }

    pub async fn stop(&self) {
        let _guard = self.op_mu.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        self.reset_tailscale_telemetry("");
        let (sb_proc, x_proc, was_running) = {
            let mut st = self.state.write().unwrap();
            let was = st.running;
            st.stopping = true;
            st.running = false;
            st.clash = None;
            st.topology_hash.clear();
            st.included_tags.clear();
            st.group_selections.clear();
            st.desired_group_selections.clear();
            st.desired_clash_mode.clear();
            st.clash_mode_synced = true;
            st.desired_active_tag.clear();
            st.active_tag_synced = true;
            st.selector_drift_pending = false;
            st.lb_shard_targets.clear();
            st.lb_shard_selections.clear();
            st.desired_lb_shard_selections.clear();
            st.lb_native_selectors.clear();
            st.scoped_tags = Arc::default();
            st.tun_enabled = false;
            st.active_tag.clear();
            st.app_packages.clear();
            (st.singbox_proc.take(), st.xray_proc.take(), was)
        };
        self.invalidate_group_selections_cache();
        self.invalidate_lb_pool_cache();
        let mut sb_guard = ManagedProcGuard(sb_proc);
        let mut x_guard = ManagedProcGuard(x_proc);
        sb_guard.terminate(Duration::from_secs(5)).await;
        x_guard.shutdown().await;
        if was_running {
            self.append_log("system", "info", "proxy cores stopped");
        }
    }

    fn watch_exit(self: &Arc<Self>, proc: ManagedProc, core: &'static str) {
        let orch = Arc::clone(self);
        let mut rx = proc.exited_rx.clone();
        let pid = proc.pid;
        tokio::spawn(async move {
            let exit_res = loop {
                if let Some(res) = rx.borrow().clone() {
                    break res;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            };
            let (should_notify, last_err, exit_fn, orphan_xray) = {
                let mut st = orch.state.write().unwrap();
                let expected_stop = st.stopping;
                let is_current = match core {
                    "sing-box" => st.singbox_proc.as_ref().is_some_and(|p| p.pid == pid),
                    _ => st.xray_proc.as_ref().is_some_and(|p| p.pid == pid),
                };
                let mut orphan_x = None;
                if is_current && !expected_stop {
                    if core == "sing-box" {
                        st.running = false;
                        st.singbox_proc = None;
                        st.xray_expected = false;
                        orphan_x = st.xray_proc.take();
                        st.tun_enabled = false;
                        st.clash = None;
                    } else {
                        st.xray_proc = None;
                    }
                    st.last_error = match exit_res {
                        Ok(0) => format!("{core} exited unexpectedly"),
                        Ok(code) => format!("{core} exited unexpectedly: exit status {code}"),
                        Err(e) => orch.redact_string(&format!("{core} exited unexpectedly: {e}")),
                    };
                }
                (
                    is_current && !expected_stop,
                    st.last_error.clone(),
                    st.unexpected_exit_fn.clone(),
                    orphan_x,
                )
            };
            if let Some(mut xp) = orphan_xray {
                terminate_and_wait(&mut xp, Duration::from_secs(2)).await;
            }
            if should_notify {
                orch.append_log(core, "error", &last_err);
                if let Some(cb) = exit_fn {
                    cb(core.to_string());
                }
            }
        });
    }

    pub async fn probe_nodes_with_options(
        self: &Arc<Self>,
        nodes: &[Node],
        opts: ProbeOptions,
    ) -> HashMap<String, ProbeResult> {
        self.probe_nodes_for_batch(None, nodes, opts).await
    }

    pub(crate) async fn probe_nodes_for_batch(
        self: &Arc<Self>,
        sequence: Option<u64>,
        nodes: &[Node],
        opts: ProbeOptions,
    ) -> HashMap<String, ProbeResult> {
        let mode = normalize_probe_mode(&opts.mode);
        let test_url = if opts.test_url.trim().is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            opts.test_url.trim()
        };
        let speed_down_url = if opts.speed_down_url.trim().is_empty() {
            DEFAULT_SPEED_DOWN_URL
        } else {
            opts.speed_down_url.trim()
        };
        let speed_up_url = if opts.speed_up_url.trim().is_empty() {
            DEFAULT_SPEED_UP_URL
        } else {
            opts.speed_up_url.trim()
        };
        let timeout = if opts.timeout.is_zero() {
            Duration::from_secs(5)
        } else {
            opts.timeout
        };
        let timeout_ms = (timeout.as_millis() as i32).max(1);

        let mut results: HashMap<String, ProbeResult> = HashMap::with_capacity(nodes.len());
        let mut seen = HashSet::new();
        let mut valid_nodes: Vec<Node> = Vec::new();
        for n in nodes {
            if n.id.is_empty() || !seen.insert(n.id.clone()) {
                continue;
            }
            if let Err(e) = n.validate() {
                results.insert(
                    n.id.clone(),
                    ProbeResult {
                        node_id: n.id.clone(),
                        latency_ms: -1,
                        ping_ms: -1,
                        mode: mode.to_string(),
                        error: e,
                        ..Default::default()
                    },
                );
                continue;
            }
            valid_nodes.push(n.clone());
        }
        if valid_nodes.is_empty() {
            return results;
        }

        let mut ping_map: HashMap<String, i64> = HashMap::new();
        if mode == "ping" || mode == "full" {
            let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
            let mut join_set = tokio::task::JoinSet::new();
            let ping_mark = opts.default_mark;
            for n in &valid_nodes {
                let sem_c = Arc::clone(&sem);
                let node_c = n.clone();
                let orch_c = Arc::clone(self);
                let mode_s = mode.to_string();
                join_set.spawn(async move {
                    let _permit = sem_c.acquire().await.ok();
                    let res = dial_tcp_ping(&node_c, timeout, ping_mark).await;
                    (node_c.id, res, mode_s, orch_c)
                });
            }
            while let Some(res_join) = join_set.join_next().await {
                if let Ok((nid, res, mode_s, orch_c)) = res_join {
                    match res {
                        Ok(ms) => {
                            ping_map.insert(nid.clone(), ms);
                            if mode == "ping" {
                                results.insert(
                                    nid.clone(),
                                    ProbeResult {
                                        node_id: nid,
                                        // Keep TCP ping RTT strictly in ping_ms; leave latency_ms=0 so
                                        // TCP reachability is never mistaken for an end-to-end urltest.
                                        latency_ms: 0,
                                        ping_ms: ms,
                                        mode: mode_s,
                                        ..Default::default()
                                    },
                                );
                            }
                        }
                        Err(e) => {
                            ping_map.insert(nid.clone(), -1);
                            if mode == "ping" {
                                results.insert(
                                    nid.clone(),
                                    ProbeResult {
                                        node_id: nid,
                                        latency_ms: 0,
                                        ping_ms: -1,
                                        mode: mode_s,
                                        error: orch_c.redact_string(&e),
                                        ..Default::default()
                                    },
                                );
                            }
                        }
                    }
                }
            }
            if mode == "ping" {
                return results;
            }
        }

        let mut urls_to_check = vec![test_url];
        if matches!(mode, "speed" | "speed_down" | "full") && !speed_down_url.is_empty() {
            urls_to_check.push(speed_down_url);
        }
        if matches!(mode, "speed" | "full") && !speed_up_url.is_empty() {
            urls_to_check.push(speed_up_url);
        }
        for raw_u in urls_to_check {
            let ok = url::Url::parse(raw_u).is_ok_and(|u| {
                u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty())
            });
            if !ok {
                for n in &valid_nodes {
                    results.insert(
                        n.id.clone(),
                        ProbeResult {
                            node_id: n.id.clone(),
                            latency_ms: -1,
                            mode: mode.to_string(),
                            error: "probe URL must use HTTPS".into(),
                            ..Default::default()
                        },
                    );
                }
                return results;
            }
        }

        let sb_bin = match self.resolve_singbox_binary() {
            Ok(b) => b,
            Err(e) => {
                for n in &valid_nodes {
                    results.insert(
                        n.id.clone(),
                        ProbeResult {
                            node_id: n.id.clone(),
                            latency_ms: -1,
                            ping_ms: ping_map.get(&n.id).copied().unwrap_or(0),
                            mode: mode.to_string(),
                            error: e.clone(),
                            ..Default::default()
                        },
                    );
                }
                return results;
            }
        };
        let include_naive = cronet_available(&sb_bin);
        let mut filtered: Vec<Node> = Vec::new();
        for n in valid_nodes {
            if n.protocol == Protocol::Naive && !include_naive {
                results.insert(
                    n.id.clone(),
                    ProbeResult {
                        node_id: n.id.clone(),
                        latency_ms: -1,
                        ping_ms: ping_map.get(&n.id).copied().unwrap_or(0),
                        mode: mode.to_string(),
                        error: "libcronet is unavailable for NaiveProxy node".into(),
                        ..Default::default()
                    },
                );
            } else {
                filtered.push(n);
            }
        }
        if filtered.is_empty() {
            return results;
        }

        let local_dns = if opts.local_dns.trim().is_empty() {
            "223.5.5.5"
        } else {
            opts.local_dns.trim()
        };
        let group_detour_id = opts.group_detour_id.trim();

        if matches!(mode, "speed" | "speed_down" | "full") {
            for chunk in filtered.chunks(SPEED_BATCH_SIZE) {
                let batch = self
                    .probe_speed_batch(
                        &sb_bin,
                        include_naive,
                        chunk,
                        &opts.all_nodes,
                        &opts.all_groups,
                        group_detour_id,
                        mode,
                        test_url,
                        speed_down_url,
                        speed_up_url,
                        local_dns,
                        opts.android_mode,
                        &opts.protect_path,
                        &opts.android_netif_path,
                        opts.default_mark,
                        &opts.default_interface,
                        opts.disable_ipv6,
                        timeout,
                    )
                    .await;
                for mut r in batch {
                    if let Some(&p) = ping_map.get(&r.node_id) {
                        r.ping_ms = p;
                    }
                    results.insert(r.node_id.clone(), r);
                }
            }
            return results;
        }

        // Default urltest mode: live Clash API fast path + single sandbox batch
        let mut live_nodes: Vec<Node> = Vec::new();
        let mut sandbox_nodes: Vec<Node> = Vec::new();
        let (live_client, lb_endpoint) = {
            let st = self.state.read().unwrap();
            let client = st.running.then(|| st.clash.clone()).flatten();
            let endpoint = (st.running
                && !st.lb_native_selectors.is_empty()
                && !st.core_ctrl_addr.is_empty()
                && !st.core_ctrl_token.is_empty())
            .then(|| (st.core_ctrl_addr.clone(), st.core_ctrl_token.clone()));
            (client, endpoint.zip(sequence))
        };
        if let Some(ref client) = live_client {
            if group_detour_id.is_empty() {
                if let Ok(proxies_res) = client.get_proxies(Duration::from_secs(2)).await {
                    for n in filtered {
                        if proxies_res.proxies.contains_key(&node_tag(&n.id)) {
                            live_nodes.push(n);
                        } else {
                            sandbox_nodes.push(n);
                        }
                    }
                } else {
                    sandbox_nodes = filtered;
                }
            } else {
                sandbox_nodes = filtered;
            }
        } else {
            sandbox_nodes = filtered;
        }

        let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let mut live_join_set = tokio::task::JoinSet::new();
        if let Some(client) = live_client {
            for n in live_nodes {
                let sem_c = Arc::clone(&sem);
                let client_c = client.clone();
                let orch_c = Arc::clone(self);
                let url_s = test_url.to_string();
                live_join_set.spawn(async move {
                    let _permit = sem_c.acquire().await.ok();
                    match client_c
                        .probe_delay(&node_tag(&n.id), &url_s, timeout_ms)
                        .await
                    {
                        Ok(d) => ProbeResult {
                            node_id: n.id,
                            latency_ms: d as i64,
                            mode: "urltest".into(),
                            ..Default::default()
                        },
                        Err(e) => ProbeResult {
                            node_id: n.id,
                            latency_ms: -1,
                            mode: "urltest".into(),
                            error: orch_c.redact_string(&e),
                            ..Default::default()
                        },
                    }
                });
            }
        }

        let sandbox_results = if !sandbox_nodes.is_empty() {
            self.probe_in_single_sandbox(
                &sb_bin,
                include_naive,
                &sandbox_nodes,
                &opts.all_nodes,
                &opts.all_groups,
                group_detour_id,
                test_url,
                local_dns,
                opts.android_mode,
                &opts.protect_path,
                &opts.android_netif_path,
                opts.default_mark,
                &opts.default_interface,
                opts.disable_ipv6,
                timeout_ms,
            )
            .await
        } else {
            Vec::new()
        };

        let mut delays = HashMap::new();
        while let Some(res_join) = live_join_set.join_next().await {
            if let Ok(r) = res_join {
                if lb_endpoint.is_some() {
                    delays.insert(node_tag(&r.node_id), r.latency_ms);
                }
                results.insert(r.node_id.clone(), r);
            }
        }
        if let Some(((addr, token), sequence)) = lb_endpoint.filter(|_| !delays.is_empty()) {
            // Older wrappers return 404 and continue their normal periodic checks.
            // A separate endpoint prevents accidentally triggering a full-group refresh.
            if let Ok(client) = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(750))
                .build()
            {
                let _ = client
                    .post(format!("http://{addr}/load-balance/observations"))
                    .bearer_auth(token)
                    .json(&serde_json::json!({"url":test_url,"delays":delays,"sequence":sequence}))
                    .send()
                    .await;
                self.invalidate_lb_pool_cache();
            }
        }
        for mut r in sandbox_results {
            r.mode = "urltest".into();
            results.insert(r.node_id.clone(), r);
        }
        results
    }

    fn make_temp_dir(&self, prefix: &str) -> Result<PathBuf, String> {
        let base = self.work_dir.join("tmp");
        let _ = std::fs::create_dir_all(&base);
        let dir = base.join(format!(
            "{prefix}{}-{}",
            std::process::id(),
            random_hex_secret(4)
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_in_single_sandbox(
        self: &Arc<Self>,
        sb_bin: &str,
        include_naive: bool,
        nodes: &[Node],
        all_nodes: &[Node],
        all_groups: &[Group],
        group_detour_id: &str,
        test_url: &str,
        local_dns: &str,
        android_mode: bool,
        protect_path: &str,
        android_netif_path: &str,
        default_mark: u32,
        default_interface: &str,
        disable_ipv6: bool,
        timeout_ms: i32,
    ) -> Vec<ProbeResult> {
        let fail_all = |msg: String| -> Vec<ProbeResult> {
            nodes
                .iter()
                .map(|n| ProbeResult {
                    node_id: n.id.clone(),
                    latency_ms: -1,
                    error: msg.clone(),
                    ..Default::default()
                })
                .collect()
        };

        let _android_permit = if android_mode {
            match self.android_sandbox_sem.acquire().await {
                Ok(p) => Some(p),
                Err(e) => return fail_all(e.to_string()),
            }
        } else {
            None
        };

        let tmp_dir = match self.make_temp_dir("prismray-probe-") {
            Ok(d) => d,
            Err(e) => return fail_all(e),
        };
        let _cleanup = TempDirGuard(tmp_dir.clone());

        let (compile_nodes, mut compile_groups) =
            expand_detour_dependencies(nodes, all_nodes, all_groups, group_detour_id);
        let upstream_auto_tags: Vec<String> = compile_groups
            .iter()
            .filter(|g| {
                matches!(
                    canonical_group_strategy(&g.strategy).as_str(),
                    "urltest" | "failover"
                )
            })
            .map(|g| group_auto_tag(&g.id))
            .collect();
        const SYN_PROBE_GROUP_ID: &str = "probe-group-detour";
        if !group_detour_id.is_empty() {
            compile_groups.push(Group {
                id: SYN_PROBE_GROUP_ID.into(),
                name: "probe-group".into(),
                strategy: "selector".into(),
                node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
                detour_id: group_detour_id.into(),
                ..Default::default()
            });
        }

        let probe_xray_user = format!("prx-{}", random_hex_secret(8));
        let probe_xray_pass = random_hex_secret(16);
        let mut xray_specs = Vec::new();
        let mut bridge_ports = HashMap::new();
        for n in &compile_nodes {
            if n.requires_xray() {
                match free_port() {
                    Ok(p) => {
                        bridge_ports.insert(n.id.clone(), p);
                        xray_specs.push(BridgeSpec {
                            node: n.clone(),
                            listen_port: p,
                            auth_username: probe_xray_user.clone(),
                            auth_password: probe_xray_pass.clone(),
                        });
                    }
                    Err(e) => return fail_all(e),
                }
            }
        }
        let _probe_xray_secret_guard = if !xray_specs.is_empty() {
            self.register_ephemeral_secret(&probe_xray_pass)
        } else {
            None
        };

        let mut x_guard = ManagedProcGuard::none();
        if !xray_specs.is_empty() {
            let xray_bin = match self.resolve_xray_binary() {
                Ok(b) => b,
                Err(e) => return fail_all(format!("Xray binary missing for probe: {e}")),
            };
            let xray_mark = if default_mark != 0 && tun::has_mark_capability(&xray_bin) {
                default_mark
            } else {
                0
            };
            let xray_iface =
                if !android_mode && (cfg!(target_os = "linux") || cfg!(target_os = "macos")) {
                    default_interface.trim()
                } else {
                    ""
                };
            let x_doc =
                match xray::generate_probe_config_with_opts(&xray_specs, xray_mark, xray_iface) {
                    Ok(d) => d,
                    Err(e) => return fail_all(e),
                };
            let x_json = match x_doc.to_json() {
                Ok(j) => j,
                Err(e) => return fail_all(e.to_string()),
            };
            let x_cfg = tmp_dir.join("xray-probe.json");
            if let Err(e) = fileutil::write_private(&x_cfg, &x_json) {
                return fail_all(e.to_string());
            }
            let xp = match self
                .spawn_managed(
                    "xray-probe",
                    &xray_bin,
                    &["run", "-config", x_cfg.to_string_lossy().as_ref()],
                    &[],
                    None,
                    None,
                )
                .await
            {
                Ok(p) => p,
                Err(e) => return fail_all(e),
            };
            x_guard = ManagedProcGuard::new(xp);
            for spec in &xray_specs {
                if let Err(e) = wait_port_or_exit(
                    spec.listen_port,
                    Duration::from_secs(3),
                    &mut x_guard.as_mut().unwrap().exited_rx,
                )
                .await
                {
                    x_guard.shutdown().await;
                    return fail_all(format!("probe xray failed: {e}"));
                }
            }
        }

        let (clash_port, mixed_port) = match (free_port(), free_port()) {
            (Ok(c), Ok(m)) => (c, m),
            (Err(e), _) | (_, Err(e)) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };
        let clash_secret = random_hex_secret(12);
        let sb_mark = if default_mark != 0 && tun::has_mark_capability(sb_bin) {
            default_mark
        } else {
            0
        };
        let sb_iface = if !android_mode && (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
        {
            default_interface.trim().to_string()
        } else {
            String::new()
        };
        let compiled = match singbox::compile(CompileInput {
            nodes: compile_nodes,
            groups: compile_groups,
            active_node_id: nodes[0].id.clone(),
            mixed_port,
            clash_api_port: clash_port,
            clash_api_secret: clash_secret.clone(),
            enable_tun: false,
            android_mode,
            protect_path: protect_path.into(),
            default_mark: sb_mark,
            default_interface: sb_iface,
            routing: RoutingProfile {
                mode: "rule".into(),
                domain_strategy: if disable_ipv6 {
                    "ipv4_only".into()
                } else {
                    "prefer_ipv4".into()
                },
                disable_ipv6: Some(disable_ipv6),
                local_dns: local_dns.into(),
                remote_dns: "https://1.1.1.1/dns-query".into(),
                log_level: "error".into(),
                ..RoutingProfile::default_profile()
            },
            xray_bridge_ports: bridge_ports,
            xray_bridge_username: if xray_specs.is_empty() {
                String::new()
            } else {
                probe_xray_user
            },
            xray_bridge_password: if xray_specs.is_empty() {
                String::new()
            } else {
                probe_xray_pass
            },
            include_naive,
            ..Default::default()
        }) {
            Ok(c) => c,
            Err(e) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };

        let sb_cfg = tmp_dir.join("sing-box-probe.json");
        if let Err(e) = fileutil::write_private(&sb_cfg, &compiled.raw) {
            x_guard.shutdown().await;
            return fail_all(e.to_string());
        }
        let mut extra_env =
            android_sandbox_extra_env(android_mode, protect_path, android_netif_path);
        extra_env.push(("TMPDIR".into(), tmp_dir.to_string_lossy().into_owned()));
        let stderr_tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(8)));
        let tmp_dir_str = tmp_dir.to_string_lossy().into_owned();
        let sb_proc = match self
            .spawn_managed(
                "sing-box-probe",
                sb_bin,
                &[
                    "run",
                    "-D",
                    &tmp_dir_str,
                    "-c",
                    sb_cfg.to_string_lossy().as_ref(),
                ],
                &extra_env,
                None,
                Some(Arc::clone(&stderr_tail)),
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };
        let mut sb_guard = ManagedProcGuard::new(sb_proc);

        let sandbox_clash = ClashClient::new(&format!("127.0.0.1:{clash_port}"), &clash_secret);
        let ready = wait_clash_ready(
            &sandbox_clash,
            Duration::from_secs(5),
            &mut sb_guard.as_mut().unwrap().exited_rx,
        )
        .await;
        if let Err(e) = ready {
            sb_guard.shutdown().await;
            x_guard.shutdown().await;
            let detail = {
                let q = stderr_tail.lock().unwrap();
                self.redact_string(&q.iter().cloned().collect::<Vec<_>>().join(" | "))
            };
            return fail_all(if detail.is_empty() {
                format!("probe sing-box failed: {e}")
            } else {
                format!("probe sing-box failed: {e} ({detail})")
            });
        }

        let proxies_res = match sandbox_clash.get_proxies(Duration::from_secs(5)).await {
            Ok(p) => p,
            Err(e) => {
                sb_guard.shutdown().await;
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };

        // Pre-probe upstream urltest/failover detour groups so sing-box picks a live relay before target tests.
        for ug_tag in &upstream_auto_tags {
            if proxies_res.proxies.contains_key(ug_tag) {
                let _ = sandbox_clash
                    .probe_group_delay(ug_tag, test_url, timeout_ms.min(8000))
                    .await;
            }
        }

        let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();
        for n in nodes {
            let mut tag = node_tag(&n.id);
            if !group_detour_id.is_empty() {
                let scoped = compiled.scoped_tags.member(&n.id, SYN_PROBE_GROUP_ID);
                if proxies_res.proxies.contains_key(&scoped) {
                    tag = scoped;
                }
            }
            if !proxies_res.proxies.contains_key(&tag) {
                let nid = n.id.clone();
                join_set.spawn(async move {
                    ProbeResult {
                        node_id: nid,
                        latency_ms: -1,
                        error: format!("tag {tag} does not expose Clash delay probing"),
                        ..Default::default()
                    }
                });
                continue;
            }
            let sem_c = Arc::clone(&sem);
            let clash_c = sandbox_clash.clone();
            let orch_c = Arc::clone(self);
            let nid = n.id.clone();
            let url_s = test_url.to_string();
            join_set.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                match clash_c.probe_delay(&tag, &url_s, timeout_ms).await {
                    Ok(d) => ProbeResult {
                        node_id: nid,
                        latency_ms: d as i64,
                        ..Default::default()
                    },
                    Err(e) => ProbeResult {
                        node_id: nid,
                        latency_ms: -1,
                        error: orch_c.redact_string(&e),
                        ..Default::default()
                    },
                }
            });
        }
        let mut out = Vec::with_capacity(nodes.len());
        while let Some(res_join) = join_set.join_next().await {
            if let Ok(r) = res_join {
                out.push(r);
            }
        }
        sb_guard.shutdown().await;
        x_guard.shutdown().await;
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_speed_batch(
        self: &Arc<Self>,
        sb_bin: &str,
        include_naive: bool,
        nodes: &[Node],
        all_nodes: &[Node],
        all_groups: &[Group],
        group_detour_id: &str,
        mode: &str,
        test_url: &str,
        down_url: &str,
        up_url: &str,
        local_dns: &str,
        android_mode: bool,
        protect_path: &str,
        android_netif_path: &str,
        default_mark: u32,
        default_interface: &str,
        disable_ipv6: bool,
        timeout: Duration,
    ) -> Vec<ProbeResult> {
        let fail_all = |msg: String| -> Vec<ProbeResult> {
            nodes
                .iter()
                .map(|n| ProbeResult {
                    node_id: n.id.clone(),
                    latency_ms: -1,
                    mode: mode.to_string(),
                    error: msg.clone(),
                    ..Default::default()
                })
                .collect()
        };

        let _android_permit = if android_mode {
            match self.android_sandbox_sem.acquire().await {
                Ok(p) => Some(p),
                Err(e) => return fail_all(e.to_string()),
            }
        } else {
            None
        };

        let tmp_dir = match self.make_temp_dir("prismray-speed-") {
            Ok(d) => d,
            Err(e) => return fail_all(e),
        };
        let _cleanup = TempDirGuard(tmp_dir.clone());

        let (compile_nodes, mut compile_groups) =
            expand_detour_dependencies(nodes, all_nodes, all_groups, group_detour_id);
        let upstream_auto_tags: Vec<String> = compile_groups
            .iter()
            .filter(|g| {
                matches!(
                    canonical_group_strategy(&g.strategy).as_str(),
                    "urltest" | "failover"
                )
            })
            .map(|g| group_auto_tag(&g.id))
            .collect();
        let speed_xray_user = format!("prx-{}", random_hex_secret(8));
        let speed_xray_pass = random_hex_secret(16);
        let mut xray_specs = Vec::new();
        let mut bridge_ports = HashMap::new();
        for n in &compile_nodes {
            if n.requires_xray() {
                match free_port() {
                    Ok(p) => {
                        bridge_ports.insert(n.id.clone(), p);
                        xray_specs.push(BridgeSpec {
                            node: n.clone(),
                            listen_port: p,
                            auth_username: speed_xray_user.clone(),
                            auth_password: speed_xray_pass.clone(),
                        });
                    }
                    Err(e) => return fail_all(e),
                }
            }
        }
        let _speed_xray_secret_guard = if !xray_specs.is_empty() {
            self.register_ephemeral_secret(&speed_xray_pass)
        } else {
            None
        };

        let mut x_guard = ManagedProcGuard::none();
        if !xray_specs.is_empty() {
            let xray_bin = match self.resolve_xray_binary() {
                Ok(b) => b,
                Err(e) => return fail_all(format!("Xray binary missing for speed test: {e}")),
            };
            let xray_mark = if default_mark != 0 && tun::has_mark_capability(&xray_bin) {
                default_mark
            } else {
                0
            };
            let xray_iface =
                if !android_mode && (cfg!(target_os = "linux") || cfg!(target_os = "macos")) {
                    default_interface.trim()
                } else {
                    ""
                };
            let x_doc =
                match xray::generate_probe_config_with_opts(&xray_specs, xray_mark, xray_iface) {
                    Ok(d) => d,
                    Err(e) => return fail_all(e),
                };
            let x_json = match x_doc.to_json() {
                Ok(j) => j,
                Err(e) => return fail_all(e.to_string()),
            };
            let x_cfg = tmp_dir.join("xray-speed.json");
            if let Err(e) = fileutil::write_private(&x_cfg, &x_json) {
                return fail_all(e.to_string());
            }
            let xp = match self
                .spawn_managed(
                    "xray-speed",
                    &xray_bin,
                    &["run", "-config", x_cfg.to_string_lossy().as_ref()],
                    &[],
                    None,
                    None,
                )
                .await
            {
                Ok(p) => p,
                Err(e) => return fail_all(e),
            };
            x_guard = ManagedProcGuard::new(xp);
            for spec in &xray_specs {
                if let Err(e) = wait_port_or_exit(
                    spec.listen_port,
                    Duration::from_secs(3),
                    &mut x_guard.as_mut().unwrap().exited_rx,
                )
                .await
                {
                    x_guard.shutdown().await;
                    return fail_all(format!("speed xray failed: {e}"));
                }
            }
        }

        let (clash_port, mixed_port) = match (free_port(), free_port()) {
            (Ok(c), Ok(m)) => (c, m),
            (Err(e), _) | (_, Err(e)) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };

        let mut node_ports = HashMap::new();
        let mut listeners = Vec::with_capacity(nodes.len());
        for (i, n) in nodes.iter().enumerate() {
            let lp = match free_port() {
                Ok(p) => p,
                Err(e) => {
                    x_guard.shutdown().await;
                    return fail_all(e);
                }
            };
            node_ports.insert(n.id.clone(), lp);
            let mut lis = ListenConfig {
                id: format!("spd-{i}"),
                name: format!("speed-{}", n.id),
                protocol: "mixed".into(),
                address: "127.0.0.1".into(),
                port: lp,
                enabled: true,
                ..Default::default()
            };
            if !group_detour_id.is_empty() {
                let syn_id = format!("probe-spd-detour-{i}");
                compile_groups.push(Group {
                    id: syn_id.clone(),
                    name: format!("probe-{}", n.id),
                    strategy: "selector".into(),
                    node_ids: vec![n.id.clone()],
                    selected_node_id: n.id.clone(),
                    detour_id: group_detour_id.into(),
                    ..Default::default()
                });
                lis.target_group_id = syn_id;
            } else {
                lis.node_ids = vec![n.id.clone()];
            }
            listeners.push(lis);
        }

        let clash_secret = random_hex_secret(12);
        let sb_mark = if default_mark != 0 && tun::has_mark_capability(sb_bin) {
            default_mark
        } else {
            0
        };
        let sb_iface = if !android_mode && (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
        {
            default_interface.trim().to_string()
        } else {
            String::new()
        };
        let compiled = match singbox::compile(CompileInput {
            nodes: compile_nodes,
            groups: compile_groups,
            listeners,
            active_node_id: nodes[0].id.clone(),
            mixed_port,
            clash_api_port: clash_port,
            clash_api_secret: clash_secret.clone(),
            enable_tun: false,
            android_mode,
            protect_path: protect_path.into(),
            default_mark: sb_mark,
            default_interface: sb_iface,
            routing: RoutingProfile {
                mode: "rule".into(),
                domain_strategy: if disable_ipv6 {
                    "ipv4_only".into()
                } else {
                    "prefer_ipv4".into()
                },
                disable_ipv6: Some(disable_ipv6),
                local_dns: local_dns.into(),
                remote_dns: "https://1.1.1.1/dns-query".into(),
                webrtc_mode: "direct".into(),
                log_level: "error".into(),
                ..RoutingProfile::default_profile()
            },
            xray_bridge_ports: bridge_ports,
            xray_bridge_username: if xray_specs.is_empty() {
                String::new()
            } else {
                speed_xray_user
            },
            xray_bridge_password: if xray_specs.is_empty() {
                String::new()
            } else {
                speed_xray_pass
            },
            include_naive,
            ..Default::default()
        }) {
            Ok(c) => c,
            Err(e) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };

        let sb_cfg = tmp_dir.join("sing-box-speed.json");
        if let Err(e) = fileutil::write_private(&sb_cfg, &compiled.raw) {
            x_guard.shutdown().await;
            return fail_all(e.to_string());
        }
        let mut extra_env =
            android_sandbox_extra_env(android_mode, protect_path, android_netif_path);
        extra_env.push(("TMPDIR".into(), tmp_dir.to_string_lossy().into_owned()));
        let stderr_tail = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(8)));
        let tmp_dir_str = tmp_dir.to_string_lossy().into_owned();
        let sb_proc = match self
            .spawn_managed(
                "sing-box-speed",
                sb_bin,
                &[
                    "run",
                    "-D",
                    &tmp_dir_str,
                    "-c",
                    sb_cfg.to_string_lossy().as_ref(),
                ],
                &extra_env,
                None,
                Some(Arc::clone(&stderr_tail)),
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                x_guard.shutdown().await;
                return fail_all(e);
            }
        };
        let mut sb_guard = ManagedProcGuard::new(sb_proc);

        let sandbox_clash = ClashClient::new(&format!("127.0.0.1:{clash_port}"), &clash_secret);
        if let Err(e) = wait_clash_ready(
            &sandbox_clash,
            Duration::from_secs(5),
            &mut sb_guard.as_mut().unwrap().exited_rx,
        )
        .await
        {
            sb_guard.shutdown().await;
            x_guard.shutdown().await;
            let detail = {
                let q = stderr_tail.lock().unwrap();
                self.redact_string(&q.iter().cloned().collect::<Vec<_>>().join(" | "))
            };
            return fail_all(if detail.is_empty() {
                format!("speed sandbox failed: {e}")
            } else {
                format!("speed sandbox failed: {e} ({detail})")
            });
        }

        // Warm up upstream urltest/failover detour groups before speed measurement.
        if !upstream_auto_tags.is_empty() {
            if let Ok(proxies_res) = sandbox_clash.get_proxies(Duration::from_secs(3)).await {
                let warmup_ms = (timeout.as_millis() as i32).clamp(2000, 8000);
                for ug_tag in &upstream_auto_tags {
                    if proxies_res.proxies.contains_key(ug_tag) {
                        let _ = sandbox_clash
                            .probe_group_delay(ug_tag, test_url, warmup_ms)
                            .await;
                    }
                }
            }
        }

        let sem = Arc::new(Semaphore::new(SPEED_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();
        for n in nodes {
            let sem_c = Arc::clone(&sem);
            let orch_c = Arc::clone(self);
            let nid = n.id.clone();
            let port = node_ports[&nid];
            let mode_s = mode.to_string();
            let test_u = test_url.to_string();
            let down_u = down_url.to_string();
            let up_u = up_url.to_string();
            join_set.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let mut res = ProbeResult {
                    node_id: nid,
                    mode: mode_s.clone(),
                    ..Default::default()
                };
                let proxy = match reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) {
                    Ok(p) => p,
                    Err(e) => {
                        res.latency_ms = -1;
                        res.error = e.to_string();
                        return res;
                    }
                };
                let lat_client = match reqwest::Client::builder()
                    .no_proxy()
                    .proxy(proxy.clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(USER_AGENT)
                    .build()
                {
                    Ok(c) => c,
                    Err(e) => {
                        res.latency_ms = -1;
                        res.error = e.to_string();
                        return res;
                    }
                };
                let client = match reqwest::Client::builder()
                    .no_proxy()
                    .proxy(proxy)
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(USER_AGENT)
                    .build()
                {
                    Ok(c) => c,
                    Err(e) => {
                        res.latency_ms = -1;
                        res.error = e.to_string();
                        return res;
                    }
                };

                if mode_s == "full" || mode_s == "speed_down" {
                    let t0 = Instant::now();
                    let head_res =
                        tokio::time::timeout(timeout, lat_client.head(&test_u).send()).await;
                    let final_res = match head_res {
                        Ok(Ok(resp))
                            if resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED =>
                        {
                            tokio::time::timeout(timeout, lat_client.get(&test_u).send()).await
                        }
                        other => other,
                    };
                    match final_res {
                        Ok(Ok(resp)) => {
                            let code = resp.status().as_u16();
                            if (200..400).contains(&code) {
                                res.latency_ms = (t0.elapsed().as_millis() as i64).max(1);
                            } else {
                                res.latency_ms = -1;
                                res.error = format!("probe URL returned HTTP {code}");
                            }
                        }
                        Ok(Err(e)) => {
                            res.latency_ms = -1;
                            res.error = orch_c.redact_string(&e.to_string());
                        }
                        Err(_) => {
                            res.latency_ms = -1;
                            res.error = "latency probe timed out".into();
                        }
                    }
                }
                if mode_s == "speed_down" && !res.error.is_empty() && res.latency_ms < 0 {
                    return res;
                }

                // Download throughput: separate connect+headers timeout from the 4s streaming window.
                let hdr_timeout = timeout.max(Duration::from_secs(6));
                match tokio::time::timeout(hdr_timeout, client.get(&down_u).send()).await {
                    Ok(Ok(resp)) => {
                        if !resp.status().is_success() {
                            if res.error.is_empty() {
                                res.error = format!(
                                    "download speed probe returned HTTP {}",
                                    resp.status().as_u16()
                                );
                            }
                            if mode_s != "speed_down" || res.latency_ms <= 0 {
                                res.latency_ms = -1;
                            }
                        } else {
                            let start = Instant::now();
                            let mut total_bytes: u64 = 0;
                            let mut stream_err = String::new();
                            let mut stream = resp.bytes_stream();
                            let deadline = start + Duration::from_secs(4);
                            while Instant::now() < deadline && total_bytes < (25 << 20) {
                                let rem = deadline.saturating_duration_since(Instant::now());
                                match tokio::time::timeout(rem, stream.next()).await {
                                    Ok(Some(Ok(chunk))) => total_bytes += chunk.len() as u64,
                                    Ok(Some(Err(e))) => {
                                        stream_err = orch_c.redact_string(&e.to_string());
                                        break;
                                    }
                                    Ok(None) | Err(_) => break,
                                }
                            }
                            let elapsed = start.elapsed();
                            if total_bytes > 0 && elapsed > Duration::from_millis(20) {
                                res.down_speed_mbps = round_mbps(total_bytes, elapsed);
                            } else if res.error.is_empty() {
                                res.error = if stream_err.is_empty() {
                                    "download speed probe received 0 bytes".into()
                                } else {
                                    format!("download speed probe stream error: {stream_err}")
                                };
                                if res.latency_ms <= 0 {
                                    res.latency_ms = -1;
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        if res.error.is_empty() {
                            res.error = format!(
                                "download speed probe failed: {}",
                                orch_c.redact_string(&e.to_string())
                            );
                        }
                        if mode_s != "speed_down" || res.latency_ms <= 0 {
                            res.latency_ms = -1;
                        }
                    }
                    Err(_) => {
                        if res.error.is_empty() {
                            res.error = "download speed probe timed out".into();
                        }
                        if mode_s != "speed_down" || res.latency_ms <= 0 {
                            res.latency_ms = -1;
                        }
                    }
                }

                if mode_s != "speed_down" {
                    let payload = vec![0u8; 2 << 20];
                    let ul_start = Instant::now();
                    let ul_timeout = timeout.max(Duration::from_secs(8));
                    match tokio::time::timeout(
                        ul_timeout,
                        client
                            .post(&up_u)
                            .header("Content-Type", "application/octet-stream")
                            .body(payload)
                            .send(),
                    )
                    .await
                    {
                        Ok(Ok(resp)) if resp.status().is_success() => {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await;
                            res.up_speed_mbps = round_mbps(2 << 20, ul_start.elapsed());
                        }
                        Ok(Ok(resp)) if res.error.is_empty() && res.down_speed_mbps <= 0.0 => {
                            res.error = format!(
                                "upload speed probe returned HTTP {}",
                                resp.status().as_u16()
                            );
                        }
                        _ => {}
                    }
                }
                res
            });
        }

        let mut out = Vec::with_capacity(nodes.len());
        while let Some(res_join) = join_set.join_next().await {
            if let Ok(r) = res_join {
                out.push(r);
            }
        }
        sb_guard.shutdown().await;
        x_guard.shutdown().await;
        out
    }

    async fn spawn_with_sudo(
        self: &Arc<Self>,
        core: &'static str,
        bin: &str,
        args: &[&str],
        password: &[u8],
        tail: Option<Arc<Mutex<VecDeque<String>>>>,
    ) -> Result<ManagedProc, String> {
        let mut sudo_args: Vec<String> = ["-S", "-k", "-p", "", "--", bin]
            .iter()
            .map(|s| s.to_string())
            .collect();
        sudo_args.extend(args.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = sudo_args.iter().map(String::as_str).collect();
        let mut pw_line = Zeroizing::new(Vec::with_capacity(password.len() + 1));
        pw_line.extend_from_slice(password);
        pw_line.push(b'\n');

        let sudo_bin = tun::find_admin_tool("sudo")
            .ok_or_else(|| "trusted system sudo binary not found".to_string())?;
        let mut proc = self
            .spawn_inner(core, &sudo_bin, &refs, Some(&pw_line), &[], None, tail)
            .await?;
        proc.sudo_pass = Some(Zeroizing::new(password.to_vec()));
        Ok(proc)
    }

    async fn spawn_managed(
        self: &Arc<Self>,
        core: &'static str,
        bin: &str,
        args: &[&str],
        extra_env: &[(String, String)],
        inherit_fd: Option<i32>,
        tail: Option<Arc<Mutex<VecDeque<String>>>>,
    ) -> Result<ManagedProc, String> {
        self.spawn_inner(core, bin, args, None, extra_env, inherit_fd, tail)
            .await
    }

    fn effective_work_dir(&self) -> PathBuf {
        if !self.work_dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(&self.work_dir);
            if self.work_dir.is_absolute() {
                return self.work_dir.clone();
            }
            if let Ok(abs) = std::fs::canonicalize(&self.work_dir) {
                return abs;
            }
            if let Ok(cwd) = std::env::current_dir() {
                return cwd.join(&self.work_dir);
            }
            return self.work_dir.clone();
        }
        std::env::temp_dir()
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_inner(
        self: &Arc<Self>,
        core: &'static str,
        bin: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        extra_env: &[(String, String)],
        inherit_fd: Option<i32>,
        tail: Option<Arc<Mutex<VecDeque<String>>>>,
    ) -> Result<ManagedProc, String> {
        let mut cmd = TokioCommand::new(bin);
        // Also cover cancellation while the child is waiting for stdin.
        cmd.args(args).kill_on_drop(true);
        let work_dir = self.effective_work_dir();
        if work_dir.is_dir() {
            cmd.current_dir(&work_dir);
        }
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        // Build clean environment
        cmd.env_clear();
        for (k, v) in std::env::vars() {
            if k.starts_with("PRISMRAY_BIOMETRIC_")
                || k == "PRISMRAY_BOOTSTRAP_TOKEN"
                || k == "PRISMRAY_CORE_CTRL_TOKEN"
                || k == "PRISMRAY_TAILSCALE_STATUS_TOKEN"
            {
                continue;
            }
            cmd.env(&k, &v);
        }
        {
            let persistent_extra = self.child_extra_env.read().unwrap().clone();
            for (k, v) in persistent_extra {
                cmd.env(k, v);
            }
        }
        if cfg!(target_os = "android") {
            cmd.env("GOGC", "200");
            let limit = if core.to_ascii_lowercase().contains("xray") {
                "96MiB"
            } else {
                "160MiB"
            };
            cmd.env("GOMEMLIMIT", limit);
        } else {
            if let Ok(lim) = std::env::var("PRISMRAY_CORE_GOMEMLIMIT") {
                if !lim.trim().is_empty() {
                    cmd.env("GOMEMLIMIT", lim.trim());
                }
            }
            if let Ok(gc) = std::env::var("PRISMRAY_CORE_GOGC") {
                if !gc.trim().is_empty() {
                    cmd.env("GOGC", gc.trim());
                }
            }
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        let mut dup_fd: i32 = -1;
        #[cfg(unix)]
        {
            if let Some(raw_fd) = inherit_fd {
                let d = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 3) };
                if d < 0 {
                    return Err(format!(
                        "failed to duplicate android tun fd {raw_fd}: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                dup_fd = d;
            }
            let fd_to_bind = dup_fd;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let parent_pid = unsafe { libc::getpid() };
            unsafe {
                cmd.pre_exec(move || {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                        if libc::getppid() != parent_pid {
                            libc::_exit(1);
                        }
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        libc::setpgid(0, 0);
                    }
                    if fd_to_bind >= 0 {
                        if fd_to_bind != 3 {
                            if libc::dup2(fd_to_bind, 3) < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        } else {
                            // Clear FD_CLOEXEC if dup_fd already happened to be 3
                            libc::fcntl(3, libc::F_SETFD, 0);
                        }
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(unix))]
        let _ = inherit_fd;

        let spawn_res = cmd.spawn();
        #[cfg(unix)]
        if dup_fd >= 0 {
            unsafe {
                libc::close(dup_fd);
            }
        }
        let mut child = spawn_res.map_err(|e| format!("spawn {bin}: {e}"))?;
        let pid = child.id().unwrap_or(0);

        #[cfg(target_os = "linux")]
        if pid > 0 {
            if let Ok(raw_adj) = std::env::var("PRISMRAY_CORE_OOM_SCORE_ADJ") {
                if let Ok(adj) = raw_adj.trim().parse::<i32>() {
                    if (-1000..=1000).contains(&adj) {
                        let _ =
                            std::fs::write(format!("/proc/{pid}/oom_score_adj"), adj.to_string());
                    }
                }
            }
        }

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(data).await;
                let _ = stdin.shutdown().await;
            }
        }

        let is_log_core = core == "sing-box" || core == "xray";
        if let Some(stdout) = child.stdout.take() {
            let orch = Arc::clone(self);
            let tail_c = tail.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(ref t) = tail_c {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            let mut q = t.lock().unwrap();
                            if q.len() >= 8 {
                                q.pop_front();
                            }
                            q.push_back(trimmed.to_string());
                        }
                    }
                    if is_log_core {
                        orch.append_log(core, "", &line);
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let orch = Arc::clone(self);
            let tail_c = tail;
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(ref t) = tail_c {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            let mut q = t.lock().unwrap();
                            if q.len() >= 8 {
                                q.pop_front();
                            }
                            q.push_back(trimmed.to_string());
                        }
                    }
                    if is_log_core {
                        orch.append_log(core, "", &line);
                    }
                }
            });
        }

        let (exited_tx, exited_rx) = watch::channel(None);
        tokio::spawn(async move {
            let res = match child.wait().await {
                Ok(status) => Ok(status.code().unwrap_or(-1)),
                Err(e) => Err(e.to_string()),
            };
            let _ = exited_tx.send(Some(res));
        });

        Ok(ManagedProc {
            pid,
            cfg_path: String::new(),
            sudo_pass: None,
            exited_rx,
        })
    }

    fn set_last_error(&self, msg: &str) {
        self.state.write().unwrap().last_error = msg.to_string();
    }

    fn register_secrets(&self, input: &ApplyInput) {
        let mut seen = HashSet::new();
        let mut list = Vec::new();
        let mut add = |s: &str| {
            if s.len() >= 4 && seen.insert(s.to_string()) {
                list.push(s.to_string());
            }
        };
        add(&input.clash_api_secret);
        if let Some(ref ts) = input.tailscale {
            add(&ts.auth_key);
        }
        for l in &input.listeners {
            add(&l.username);
            add(&l.password);
        }
        for n in &input.nodes {
            for cand in [
                &n.uuid,
                &n.username,
                &n.password,
                &n.private_key,
                &n.pre_shared_key,
                &n.obfs_password,
                &n.short_id,
                &n.vless_encryption,
            ] {
                add(cand);
            }
        }
        list.sort_by_key(|s| std::cmp::Reverse(s.len()));
        *self.secrets.write().unwrap() = list;
    }

    fn register_literal_secret(&self, s: &str) {
        if s.len() < 4 {
            return;
        }
        let mut g = self.secrets.write().unwrap();
        if !g.iter().any(|x| x == s) {
            if g.len() >= 2048 {
                return;
            }
            g.push(s.to_string());
            g.sort_by_key(|x| std::cmp::Reverse(x.len()));
        }
    }

    fn register_ephemeral_secret(&self, s: &str) -> Option<EphemeralSecretGuard<'_>> {
        if s.len() < 4 {
            return None;
        }
        let id = self.ephemeral_secret_seq.fetch_add(1, Ordering::Relaxed);
        let mut g = self.ephemeral_secrets.write().unwrap();
        if g.len() >= 128 {
            g.remove(0);
        }
        g.push((id, s.to_string()));
        Some(EphemeralSecretGuard { orch: self, id })
    }

    pub fn redact_string(&self, s: &str) -> String {
        let mut out = s.to_string();
        for sec in self.secrets.read().unwrap().iter() {
            if !sec.is_empty() && out.contains(sec.as_str()) {
                out = out.replace(sec.as_str(), "[REDACTED]");
            }
        }
        for (_, sec) in self.ephemeral_secrets.read().unwrap().iter() {
            if !sec.is_empty() && out.contains(sec.as_str()) {
                out = out.replace(sec.as_str(), "[REDACTED]");
            }
        }
        out = uuid_re().replace_all(&out, "[REDACTED-UUID]").into_owned();
        out = kv_secret_re()
            .replace_all(&out, "${1}[REDACTED]")
            .into_owned();
        out
    }
}

struct EphemeralSecretGuard<'a> {
    orch: &'a Orchestrator,
    id: u64,
}

impl Drop for EphemeralSecretGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.orch.ephemeral_secrets.write() {
            g.retain(|(id, _)| *id != self.id);
        }
    }
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ansi_escape_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").unwrap()
    })
}

fn bare_sgr_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[(?:\d{1,3}(?:;\d{1,3})*)m").unwrap())
}

fn outbound_node_log_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:outbound|endpoint)/[a-zA-Z0-9_-]+\[((?:node-|group-|prismray-auto-|prismray-lb-|prismray-shard-|lb-shard-)[^\]]+)\]")
            .unwrap()
    })
}

fn xray_bridge_out_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"bridge-out-([a-zA-Z0-9_-]+)").unwrap())
}

fn tailscale_auth_url_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Waiting for authentication:\s*(https?://\S+)").unwrap())
}

fn singbox_timestamp_prefix_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:[+-]\d{4}\s+)?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+",
        )
        .unwrap()
    })
}

fn uuid_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
            .unwrap()
    })
}

fn kv_secret_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:password|secret|token|private_key|pre_shared_key|auth_key)=|bearer\s+)([^\s&"']+)"#,
        )
        .unwrap()
    })
}

pub fn strip_ansi(s: &str) -> String {
    let s1 = ansi_escape_re().replace_all(s, "");
    bare_sgr_re().replace_all(&s1, "").into_owned()
}

fn infer_log_level(msg: &str) -> &'static str {
    let upper = msg.to_ascii_uppercase();
    if upper.contains("FATAL")
        || upper.contains("PANIC")
        || upper.contains("ERROR")
        || upper.contains("[ERR]")
    {
        "error"
    } else if upper.contains("WARN") {
        "warn"
    } else if upper.contains("DEBUG") || upper.contains("TRACE") {
        "debug"
    } else {
        "info"
    }
}

pub(crate) fn is_explicit_timeout_line(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("context deadline exceeded")
        || low.contains("i/o timeout")
        || low.contains("tls handshake timeout")
        || low.contains("handshake timeout")
        || low.contains("timed out")
        || low.contains("dial tcp") && low.contains("timeout")
}

fn is_outbound_failure_line(level: &str, msg: &str) -> bool {
    if level != "error" && level != "fatal" {
        return false;
    }
    let low = msg.to_ascii_lowercase();
    if low.contains("context canceled") || low.contains("operation was canceled") {
        return false;
    }
    // Native load-balance total member exhaustion always warrants immediate reaction.
    if low.contains("load-balance") && low.contains("all ") && low.contains("attempts failed") {
        return true;
    }
    let has_outbound_ctx = low.contains("outbound/")
        || low.contains("endpoint/")
        || low.contains("bridge-out-")
        || low.contains("urltest")
        || low.contains("load-balance");
    if !has_outbound_ctx {
        return false;
    }
    is_explicit_timeout_line(&low)
        || low.contains("connection refused")
        || low.contains("network is unreachable")
        || low.contains("no route to host")
        || low.contains("handshake failure")
        || low.contains("crypto_error")
        || low.contains("bad record mac")
        || (low.contains("socks")
            && (low.contains("error") || low.contains("refused") || low.contains("timeout")))
}

struct StartupFile(PathBuf);

impl Drop for StartupFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// Own a child until it is registered or fully stopped. An Android attach or
// rollback deadline may cancel any await between spawn and registration.
struct ManagedProcGuard(Option<ManagedProc>);

impl ManagedProcGuard {
    fn none() -> Self {
        Self(None)
    }

    fn new(proc: ManagedProc) -> Self {
        Self(Some(proc))
    }

    fn as_mut(&mut self) -> Option<&mut ManagedProc> {
        self.0.as_mut()
    }

    fn release(mut self) -> Option<ManagedProc> {
        self.0.take()
    }

    async fn shutdown(&mut self) {
        self.terminate(Duration::from_secs(2)).await;
    }

    async fn terminate(&mut self, grace: Duration) {
        if let Some(p) = self.0.as_mut() {
            terminate_and_wait(p, grace).await;
            self.0 = None;
        }
    }
}

impl Drop for ManagedProcGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            if p.is_alive() {
                if let Some(pw) = p.sudo_pass.as_ref().filter(|pw| !pw.is_empty()) {
                    sudo_kill(pw, "KILL", p.pid, &p.cfg_path);
                } else {
                    signal_managed_pid(p.pid, true);
                }
            }
        }
    }
}

fn desired_group_target_tag(
    g: &Group,
    scoped_tags: &ScopedTags,
    included: &HashSet<String>,
    health_priority_rule: &str,
) -> String {
    match canonical_group_strategy(&g.strategy).as_str() {
        "selector" => {
            if g.selected_node_id.is_empty() {
                return String::new();
            }
            if !g.detour_id.trim().is_empty() {
                let scoped = scoped_tags.member(&g.selected_node_id, &g.id);
                if included.contains(&scoped) {
                    return scoped;
                }
            }
            let ntag = node_tag(&g.selected_node_id);
            if included.contains(&ntag) {
                ntag
            } else {
                String::new()
            }
        }
        "urltest" | "failover" => {
            let eff_priority = if g.priority_rule.trim().is_empty() {
                health_priority_rule.trim()
            } else {
                g.priority_rule.trim()
            };
            if (g.manual_pin || eff_priority.eq_ignore_ascii_case("speed_first"))
                && !g.selected_node_id.is_empty()
            {
                if !g.detour_id.trim().is_empty() {
                    let scoped = scoped_tags.member(&g.selected_node_id, &g.id);
                    if included.contains(&scoped) {
                        return scoped;
                    }
                }
                let ntag = node_tag(&g.selected_node_id);
                if included.contains(&ntag) {
                    return ntag;
                }
            }
            let auto_tag = group_auto_tag(&g.id);
            if included.contains(&auto_tag) {
                auto_tag
            } else {
                String::new()
            }
        }
        "loadbalance" => {
            let lb_tag = group_lb_tag(&g.id);
            if included.contains(&lb_tag) {
                lb_tag
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn collect_android_rule_packages(routing: &RoutingProfile) -> Vec<String> {
    if !routing.custom_rules_enabled_or_default() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cr in &routing.custom_rules {
        if !cr.enabled {
            continue;
        }
        for pkg in &cr.package_name {
            let clean = pkg.trim();
            if !clean.is_empty() && seen.insert(clean.to_string()) {
                out.push(clean.to_string());
            }
        }
    }
    out.sort();
    out
}

fn android_sandbox_extra_env(
    android_mode: bool,
    protect_path: &str,
    android_netif_path: &str,
) -> Vec<(String, String)> {
    if !android_mode {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !protect_path.trim().is_empty() {
        out.push(("PRISMRAY_PROTECT_PATH".into(), protect_path.trim().into()));
    }
    if !android_netif_path.trim().is_empty() {
        out.push((
            "PRISMRAY_ANDROID_NETIF_PATH".into(),
            android_netif_path.trim().into(),
        ));
    }
    out
}

fn normalize_probe_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ping" | "tcp" => "ping",
        "speed_down" | "download" => "speed_down",
        "speed" | "bandwidth" => "speed",
        "full" | "all" => "full",
        _ => "urltest",
    }
}

async fn dial_tcp_ping(n: &Node, timeout: Duration, default_mark: u32) -> Result<i64, String> {
    let host = n.address.trim();
    if host.is_empty() || n.port < 1 {
        return Err("invalid node address".into());
    }
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", n.port)
    } else {
        format!("{host}:{}", n.port)
    };
    let start = Instant::now();
    #[cfg(target_os = "linux")]
    {
        if default_mark != 0 {
            let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host(&addr))
                .await
                .map_err(|_| "tcp ping dns timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if let Some(sa) = addrs.next() {
                let sock = match sa {
                    SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
                    SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
                }
                .map_err(|e| e.to_string())?;
                use std::os::unix::io::AsRawFd;
                let mark_val: libc::c_uint = default_mark;
                // Best-effort SO_MARK to bypass Linux auto_redirect/TPROXY loops when permitted.
                unsafe {
                    libc::setsockopt(
                        sock.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        &mark_val as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                    );
                }
                let rem = timeout
                    .saturating_sub(start.elapsed())
                    .max(Duration::from_millis(200));
                tokio::time::timeout(rem, sock.connect(sa))
                    .await
                    .map_err(|_| "tcp ping timeout".to_string())?
                    .map_err(|e| e.to_string())?;
                return Ok((start.elapsed().as_millis() as i64).max(1));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = default_mark;
    tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| "tcp ping timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok((start.elapsed().as_millis() as i64).max(1))
}

fn round_mbps(bytes: u64, d: Duration) -> f64 {
    let sec = d.as_secs_f64();
    if sec <= 0.0 || bytes == 0 {
        return 0.0;
    }
    let mbps = (bytes as f64) * 8.0 / sec / 1e6;
    (mbps * 100.0).round() / 100.0
}

fn expand_detour_dependencies(
    targets: &[Node],
    all_nodes: &[Node],
    all_groups: &[Group],
    group_detour_id: &str,
) -> (Vec<Node>, Vec<Group>) {
    if all_nodes.is_empty() && all_groups.is_empty() {
        return (targets.to_vec(), Vec::new());
    }
    let mut node_by_id: HashMap<&str, &Node> = HashMap::new();
    for n in all_nodes {
        if !n.id.is_empty() {
            node_by_id.insert(&n.id, n);
        }
    }
    for n in targets {
        if !n.id.is_empty() {
            node_by_id.insert(&n.id, n);
        }
    }
    let group_by_id: HashMap<&str, &Group> = all_groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();

    let mut inc_nodes = Vec::new();
    let mut seen_nodes = HashSet::new();
    let mut inc_groups = Vec::new();
    let mut seen_groups = HashSet::new();

    #[allow(clippy::too_many_arguments)]
    fn add_node(
        n: &Node,
        depth: usize,
        node_by_id: &HashMap<&str, &Node>,
        group_by_id: &HashMap<&str, &Group>,
        inc_nodes: &mut Vec<Node>,
        seen_nodes: &mut HashSet<String>,
        inc_groups: &mut Vec<Group>,
        seen_groups: &mut HashSet<String>,
    ) {
        if n.id.is_empty() || depth > 8 || !seen_nodes.insert(n.id.clone()) {
            return;
        }
        inc_nodes.push(n.clone());
        let d = n.detour_id.trim();
        if d.is_empty() {
            return;
        }
        if let Some(&g) = group_by_id.get(d) {
            add_group(
                g,
                depth + 1,
                node_by_id,
                group_by_id,
                inc_nodes,
                seen_nodes,
                inc_groups,
                seen_groups,
            );
        } else if let Some(&relay) = node_by_id.get(d) {
            if relay.validate().is_ok() {
                add_node(
                    relay,
                    depth + 1,
                    node_by_id,
                    group_by_id,
                    inc_nodes,
                    seen_nodes,
                    inc_groups,
                    seen_groups,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_group(
        g: &Group,
        depth: usize,
        node_by_id: &HashMap<&str, &Node>,
        group_by_id: &HashMap<&str, &Group>,
        inc_nodes: &mut Vec<Node>,
        seen_nodes: &mut HashSet<String>,
        inc_groups: &mut Vec<Group>,
        seen_groups: &mut HashSet<String>,
    ) {
        if g.id.is_empty() || depth > 8 || !seen_groups.insert(g.id.clone()) {
            return;
        }
        inc_groups.push(g.clone());
        let gd = g.detour_id.trim();
        if !gd.is_empty() {
            if let Some(&rg) = group_by_id.get(gd) {
                add_group(
                    rg,
                    depth + 1,
                    node_by_id,
                    group_by_id,
                    inc_nodes,
                    seen_nodes,
                    inc_groups,
                    seen_groups,
                );
            } else if let Some(&rn) = node_by_id.get(gd) {
                if rn.validate().is_ok() {
                    add_node(
                        rn,
                        depth + 1,
                        node_by_id,
                        group_by_id,
                        inc_nodes,
                        seen_nodes,
                        inc_groups,
                        seen_groups,
                    );
                }
            }
        }
        for mid in &g.node_ids {
            if let Some(&m) = node_by_id.get(mid.as_str()) {
                if m.validate().is_ok() {
                    add_node(
                        m,
                        depth + 1,
                        node_by_id,
                        group_by_id,
                        inc_nodes,
                        seen_nodes,
                        inc_groups,
                        seen_groups,
                    );
                }
            }
        }
    }

    for n in targets {
        add_node(
            n,
            0,
            &node_by_id,
            &group_by_id,
            &mut inc_nodes,
            &mut seen_nodes,
            &mut inc_groups,
            &mut seen_groups,
        );
    }
    let gd = group_detour_id.trim();
    if !gd.is_empty() {
        if let Some(&rg) = group_by_id.get(gd) {
            add_group(
                rg,
                1,
                &node_by_id,
                &group_by_id,
                &mut inc_nodes,
                &mut seen_nodes,
                &mut inc_groups,
                &mut seen_groups,
            );
        } else if let Some(&rn) = node_by_id.get(gd) {
            if rn.validate().is_ok() {
                add_node(
                    rn,
                    1,
                    &node_by_id,
                    &group_by_id,
                    &mut inc_nodes,
                    &mut seen_nodes,
                    &mut inc_groups,
                    &mut seen_groups,
                );
            }
        }
    }
    (inc_nodes, inc_groups)
}

pub fn resolve_binary(
    name: &str,
    configured: &str,
    env_var: &str,
    android_so_name: &str,
) -> Result<String, String> {
    let check_file = |p: &Path| -> Option<String> {
        if p.as_os_str().is_empty() {
            return None;
        }
        let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if abs.is_file() {
            Some(abs.to_string_lossy().into_owned())
        } else {
            None
        }
    };

    if !android_so_name.is_empty() {
        if let Ok(native_dir) = std::env::var("PRISMRAY_NATIVE_LIB_DIR") {
            let trimmed = native_dir.trim();
            if !trimmed.is_empty() {
                if let Some(p) = check_file(&Path::new(trimmed).join(android_so_name)) {
                    return Ok(p);
                }
            }
        }
    }
    if !configured.trim().is_empty() {
        if let Some(p) = check_file(Path::new(configured.trim())) {
            return Ok(p);
        }
    }
    if !env_var.is_empty() {
        if let Ok(val) = std::env::var(env_var) {
            if let Some(p) = check_file(Path::new(val.trim())) {
                return Ok(p);
            }
        }
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.to_path_buf());
            dirs.push(exe_dir.join("binaries"));
            dirs.push(exe_dir.join("cores"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
        dirs.push(cwd.join("cores"));
        dirs.push(cwd.join("backend").join("cores"));
    }
    if cfg!(target_os = "linux") {
        dirs.push(PathBuf::from("/usr/lib/prismray-server"));
        dirs.push(PathBuf::from("/usr/lib/prismray"));
    }

    let mut candidates = vec![name.to_string()];
    if cfg!(target_os = "windows") {
        candidates.insert(0, format!("{name}.exe"));
    }
    for dir in &dirs {
        for c in &candidates {
            if let Some(p) = check_file(&dir.join(c)) {
                return Ok(p);
            }
        }
        // Versioned layouts like cores/<name>/v*/<name>
        let sub = dir.join(name);
        if let Ok(rd) = std::fs::read_dir(&sub) {
            let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
            entries.sort();
            for entry in entries.into_iter().rev() {
                for c in &candidates {
                    if let Some(p) = check_file(&entry.join(c)) {
                        return Ok(p);
                    }
                }
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for c in &candidates {
                if let Some(p) = check_file(&dir.join(c)) {
                    return Ok(p);
                }
            }
        }
    }

    Err(format!("{name} binary not found"))
}

async fn run_preflight(bin: &str, args: &[&str], work_dir: Option<&Path>) -> Result<(), String> {
    let mut cmd = TokioCommand::new(bin);
    cmd.args(args).kill_on_drop(true);
    if let Some(wd) = work_dir {
        if wd.is_dir() {
            cmd.current_dir(wd);
        }
    }
    let out = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| format!("{bin} preflight timed out"))?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let mut combined = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if combined.is_empty() {
            combined = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        if combined.is_empty() {
            combined = format!("exit status {:?}", out.status.code());
        }
        return Err(combined);
    }
    Ok(())
}

async fn wait_port_or_exit(
    port: i32,
    timeout: Duration,
    exited_rx: &mut watch::Receiver<Option<Result<i32, String>>>,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    loop {
        if let Some(res) = exited_rx.borrow().clone() {
            return match res {
                Ok(code) => Err(format!("process exited: exit status {code}")),
                Err(e) => Err(format!("process exited: {e}")),
            };
        }
        if tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {addr}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_clash_ready(
    client: &ClashClient,
    timeout: Duration,
    exited_rx: &mut watch::Receiver<Option<Result<i32, String>>>,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(res) = exited_rx.borrow().clone() {
            return match res {
                Ok(code) => Err(format!("sing-box exited: exit status {code}")),
                Err(e) => Err(format!("sing-box exited: {e}")),
            };
        }
        match client.get_proxies(Duration::from_millis(400)).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!("Clash API unreachable: {e}"));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
}

async fn terminate_and_wait(proc: &mut ManagedProc, grace: Duration) {
    if !proc.is_alive() {
        return;
    }
    if let Some(ref pw) = proc.sudo_pass {
        if !pw.is_empty() {
            sudo_kill(pw, "TERM", proc.pid, &proc.cfg_path);
        }
    } else {
        signal_managed_pid(proc.pid, false);
    }

    let wait_grace = tokio::time::timeout(grace, async {
        while proc.exited_rx.borrow().is_none() {
            if proc.exited_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await;

    if wait_grace.is_err() && proc.is_alive() {
        if let Some(ref pw) = proc.sudo_pass {
            if !pw.is_empty() {
                sudo_kill(pw, "KILL", proc.pid, &proc.cfg_path);
            }
        } else {
            signal_managed_pid(proc.pid, true);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while proc.exited_rx.borrow().is_none() {
                if proc.exited_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
    proc.sudo_pass = None;
}

fn signal_managed_pid(pid: u32, force: bool) {
    #[cfg(unix)]
    if pid > 1 {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        unsafe {
            #[cfg(not(target_os = "linux"))]
            {
                if libc::kill(-(pid as libc::pid_t), sig) == 0 {
                    return;
                }
            }
            libc::kill(pid as libc::pid_t, sig);
        }
    }
    #[cfg(windows)]
    if pid > 0 {
        let mut args = vec!["/PID".to_string(), pid.to_string(), "/T".to_string()];
        if force {
            args.push("/F".to_string());
        }
        let _ = std::process::Command::new("taskkill").args(&args).output();
    }
}

pub fn build_sudo_kill_script(sig: &str, pid: u32, cfg_path: &str) -> String {
    let clean_sig = match sig
        .trim()
        .trim_start_matches('-')
        .to_ascii_uppercase()
        .as_str()
    {
        "KILL" => "KILL",
        "INT" => "INT",
        "HUP" => "HUP",
        _ => "TERM",
    };
    let cfg_env = if cfg_path.trim().is_empty() {
        String::new()
    } else {
        format!(
            "PRISMRAY_KILL_CFG={} ",
            tun::quote_shell_token(cfg_path.trim())
        )
    };
    format!(
        r#"self=$$; pids=$(ps -eo pid=,ppid=,pgid=,args= 2>/dev/null | {cfg_env}awk -v root={pid} -v self="$self" -v gopid={} '{{ p=$1+0; pp=$2+0; pg=$3+0; if (p<=1) next; ppid[p]=pp; pgid[p]=pg; args[p]=$0; all[++n]=p; if (root>1 && pg==root && p!=root) seed[p]=1; }} END {{ my_sudo=ppid[self]; if (root>1) {{ seed[root]=1; changed=1; while (changed) {{ changed=0; for (i=1;i<=n;i++) {{ p=all[i]; if (!seed[p] && seed[ppid[p]]) {{ seed[p]=1; changed=1; }} }} }} }} cfg=ENVIRON["PRISMRAY_KILL_CFG"]; if (cfg!="") {{ for (i=1;i<=n;i++) {{ p=all[i]; if (p==self || p==my_sudo || p==gopid || ppid[p]==self) continue; a=args[p]; if (index(a, cfg)>0 && (index(a, "sing-box")>0 || index(a, "xray")>0) && index(a, "PRISMRAY_KILL_CFG")==0) seed[p]=1; }} }} for (i=1;i<=n;i++) {{ p=all[i]; if (seed[p] && p!=root && p!=self && p!=my_sudo && p!=gopid && ppid[p]!=self) print p; }} if (root>1 && root!=self && root!=my_sudo && root!=gopid) print root; }}' ); for p in $pids; do kill -s {clean_sig} "$p" 2>/dev/null || true; done"#,
        std::process::id()
    )
}

fn sudo_kill(password: &[u8], sig: &str, pid: u32, cfg_path: &str) {
    #[cfg(unix)]
    {
        use std::io::Write;
        if password.is_empty() || (pid == 0 && cfg_path.trim().is_empty()) {
            return;
        }
        let Some(sudo_bin) = tun::find_admin_tool("sudo") else {
            return;
        };
        let script = build_sudo_kill_script(sig, pid, cfg_path);
        if let Ok(mut child) = std::process::Command::new(&sudo_bin)
            .args(["-S", "-k", "-p", "", "--", "/bin/sh", "-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let mut buf = Zeroizing::new(Vec::with_capacity(password.len() + 1));
                buf.extend_from_slice(password);
                buf.push(b'\n');
                let _ = stdin.write_all(&buf);
            }
            let _ = child.wait();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (password, sig, pid, cfg_path);
    }
}

fn reclaim_dir_ownership_if_needed(dir: &Path, sudo_password: &[u8]) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        if sudo_password.is_empty() || !dir.is_dir() {
            return;
        }
        let my_uid = unsafe { libc::geteuid() };
        let my_gid = unsafe { libc::getegid() };
        let Ok(root_meta) = std::fs::symlink_metadata(dir) else {
            return;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return;
        }
        let mut needs_chown = root_meta.uid() != my_uid;
        if !needs_chown {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    if let Ok(m) = std::fs::symlink_metadata(entry.path()) {
                        if !m.file_type().is_symlink() && m.uid() != my_uid {
                            needs_chown = true;
                            break;
                        }
                    }
                }
            }
        }
        if !needs_chown {
            return;
        }
        let Some(sudo_bin) = tun::find_admin_tool("sudo") else {
            return;
        };
        let owner = format!("{my_uid}:{my_gid}");
        if let Ok(mut child) = std::process::Command::new(&sudo_bin)
            .args([
                "-S", "-k", "-p", "", "--", "chown", "-h", "-R", &owner, "--",
            ])
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let mut buf = Zeroizing::new(Vec::with_capacity(sudo_password.len() + 1));
                buf.extend_from_slice(sudo_password);
                buf.push(b'\n');
                let _ = stdin.write_all(&buf);
            }
            let _ = child.wait();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, sudo_password);
    }
}

pub fn parse_orphaned_core_pids(
    ps_output: &str,
    cfg_path: &str,
    self_pid: u32,
    parent_pid: u32,
) -> Vec<u32> {
    let cfg = cfg_path.trim();
    if cfg.is_empty() {
        return Vec::new();
    }
    let mut pids = Vec::new();
    let mut seen = HashSet::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(idx) = trimmed.find(|c: char| c.is_whitespace()) else {
            continue;
        };
        let Ok(pid) = trimmed[..idx].parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == self_pid || pid == parent_pid || !seen.insert(pid) {
            continue;
        }
        let args = &trimmed[idx..];
        if !args.contains(cfg) {
            continue;
        }
        if !args.contains("sing-box") && !args.contains("xray") {
            continue;
        }
        if args.contains("PRISMRAY_KILL_CFG") {
            continue;
        }
        pids.push(pid);
    }
    pids
}

fn find_orphaned_core_pids(cfg_path: &str) -> Vec<u32> {
    #[cfg(unix)]
    {
        if cfg_path.trim().is_empty() {
            return Vec::new();
        }
        let Ok(out) = std::process::Command::new("ps")
            .args(["-eo", "pid=,args="])
            .output()
        else {
            return Vec::new();
        };
        let ppid = unsafe { libc::getppid() as u32 };
        parse_orphaned_core_pids(
            &String::from_utf8_lossy(&out.stdout),
            cfg_path,
            std::process::id(),
            ppid,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = cfg_path;
        Vec::new()
    }
}

fn cleanup_orphaned_core(cfg_path: &str, sudo_pass: &[u8]) {
    #[cfg(unix)]
    {
        let pids = find_orphaned_core_pids(cfg_path);
        if pids.is_empty() {
            return;
        }
        let mut need_sudo = false;
        for p in pids {
            if unsafe { libc::kill(p as libc::pid_t, libc::SIGTERM) } != 0 {
                need_sudo = true;
            }
        }
        if need_sudo && !sudo_pass.is_empty() {
            sudo_kill(sudo_pass, "TERM", 0, cfg_path);
        }
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if find_orphaned_core_pids(cfg_path).is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let remaining = find_orphaned_core_pids(cfg_path);
        if remaining.is_empty() {
            return;
        }
        let mut need_sudo_kill = false;
        for p in remaining {
            if unsafe { libc::kill(p as libc::pid_t, libc::SIGKILL) } != 0 {
                need_sudo_kill = true;
            }
        }
        if need_sudo_kill && !sudo_pass.is_empty() {
            sudo_kill(sudo_pass, "KILL", 0, cfg_path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cfg_path, sudo_pass);
    }
}

pub fn free_port() -> Result<i32, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    Ok(port as i32)
}

pub fn random_hex_secret(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut buf);
    hex::encode(buf)
}

fn map_xray_log_level(sb_level: &str) -> &'static str {
    match sb_level.trim().to_ascii_lowercase().as_str() {
        "trace" | "debug" => "debug",
        "info" => "info",
        "error" | "fatal" | "panic" => "error",
        _ => "warning",
    }
}

fn topology_fingerprint(
    input: &ApplyInput,
    include_naive: bool,
    supports_native_load_balance: bool,
    supports_native_load_balance_v2: bool,
) -> String {
    #[derive(Serialize)]
    struct FpGroup<'a> {
        id: &'a str,
        strategy: String,
        filter: &'a str,
        tolerance_ms: i32,
        interval: &'a str,
        failover_trigger: String,
        high_latency_ms: i32,
        priority_rule: &'a str,
        load_balance_shards: i32,
        load_balance_mode: &'a str,
        detour_id: &'a str,
        sort_order: i32,
        node_ids: &'a [String],
    }

    let lb_member_ids: HashSet<&str> = input
        .groups
        .iter()
        .filter(|g| {
            canonical_group_strategy(&g.strategy) == "loadbalance"
                && !singbox::group_uses_any_native_load_balance(
                    g,
                    supports_native_load_balance,
                    supports_native_load_balance_v2,
                )
        })
        .flat_map(|g| g.node_ids.iter().map(String::as_str))
        .collect();
    let nodes: Vec<Node> = input
        .nodes
        .iter()
        .map(|n| {
            let mut cp = n.clone();
            cp.name.clear();
            cp.user_alias.clear();
            cp.favorite = false;
            // Only legacy regex-sharded LB member unreachability changes compiled shard membership;
            // non-LB and native LB nodes must not bust topology_hash and force TUN restarts on probe.
            cp.latency = if lb_member_ids.contains(n.id.as_str()) && cp.latency < 0 {
                -1
            } else {
                0
            };
            cp.ping_ms = 0;
            cp.down_speed_mbps = 0.0;
            cp.up_speed_mbps = 0.0;
            cp.sub_id.clear();
            cp.group.clear();
            cp.tags.clear();
            cp
        })
        .collect();

    let mut active_lb_group_id = String::new();
    let groups: Vec<FpGroup<'_>> = input
        .groups
        .iter()
        .map(|g| {
            let strat = canonical_group_strategy(&g.strategy);
            if g.id == input.active_group_id
                && strat == "loadbalance"
                && !singbox::group_uses_any_native_load_balance(
                    g,
                    supports_native_load_balance,
                    supports_native_load_balance_v2,
                )
            {
                active_lb_group_id = g.id.clone();
            }
            FpGroup {
                id: &g.id,
                strategy: strat,
                filter: &g.filter,
                tolerance_ms: g.tolerance_ms,
                interval: &g.interval,
                failover_trigger: canonical_failover_trigger(&g.failover_trigger).to_string(),
                high_latency_ms: g.high_latency_ms,
                priority_rule: &g.priority_rule,
                load_balance_shards: g.load_balance_shards,
                load_balance_mode: &g.load_balance_mode,
                detour_id: &g.detour_id,
                sort_order: g.sort_order,
                node_ids: &g.node_ids,
            }
        })
        .collect();

    let mut sorted_resolved: std::collections::BTreeMap<&String, &Vec<String>> =
        std::collections::BTreeMap::new();
    for (k, v) in &input.resolved_node_ips {
        sorted_resolved.insert(k, v);
    }

    let payload = serde_json::json!({
        "nodes": nodes,
        "groups": groups,
        "listeners": input.listeners,
        "routing": input.routing,
        "rule_sets": input.rule_sets,
        "active_lb_group_id": active_lb_group_id,
        "high_latency_ms": input.high_latency_ms,
        "health_priority_rule": input.health_priority_rule,
        "probe_url": input.probe_url,
        "connect_timeout_seconds": input.connect_timeout_seconds,
        "resolved_node_ips": sorted_resolved,
        "mixed_listen": input.mixed_listen,
        "mixed_port": input.mixed_port,
        "default_interface": input.default_interface,
        "secondary_nic_subnets": input.secondary_nic_subnets,
        "tproxy_listen": input.tproxy_listen,
        "tproxy_port": input.tproxy_port,
        "router_tun_stack": input.router_tun_stack,
        "dns_listen": input.dns_listen,
        "dns_port": input.dns_port,
        "default_mark": input.default_mark,
        "enable_tun": input.enable_tun,
        "tun_stack": input.tun_stack,
        "multi_nic": input.multi_nic,
        "android_mode": input.android_mode,
        "protect_path": input.protect_path,
        "owner_path": input.owner_path,
        "android_native_tun": input.android_native_tun,
        "android_tun_mtu": input.android_tun_mtu,
        "android_tun_generation": input.android_tun_generation,
        "include_naive": include_naive,
        "supports_native_load_balance": supports_native_load_balance,
        "supports_native_load_balance_v2": supports_native_load_balance_v2,
        "tailscale": input.tailscale,
        "tailscale_state_dir": input.tailscale_state_dir,
        "system_tailscale": input.system_tailscale,
        "system_zerotier": input.system_zerotier,
        "tun_exclude_interfaces": input.tun_exclude_interfaces,
    });
    let raw = serde_json::to_vec(&payload).unwrap_or_default();
    hex::encode(Sha256::digest(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Android mode avoids host route/DNS commands. An empty private snapshot
    // exercises real proxy restoration without running any desktop tools.
    fn isolated_runtime(dir: &Path) -> Arc<crate::api::ApiServer> {
        let store = crate::storage::Store::open(&dir.join("runtime.db")).unwrap();
        let mut config = crate::appconfig::AppConfig::default();
        config.set_runtime_dir(dir.to_string_lossy());
        let server = crate::api::ApiServer::new(Arc::new(store), config);
        server.set_mode(crate::auth::MODE_ANDROID);
        fileutil::write_private(&dir.join("system-proxy.json"), b"[]").unwrap();
        server
    }

    #[tokio::test]
    async fn fail_open_manual_stop_restores_before_waiting_for_core() {
        let dir = tempfile::tempdir().unwrap();
        let server = isolated_runtime(dir.path());
        let orch = server.ensure_orchestrator();
        let core_busy = orch.op_mu.lock().await;
        let manager = server.ensure_android_vpn();
        manager
            .start(crate::androidvpn::AndroidVpnConfig {
                protect_path: "test.sock".into(),
                ..Default::default()
            })
            .unwrap();
        #[cfg(unix)]
        let socket = dir.path().join("tun.sock");
        #[cfg(unix)]
        server
            .ensure_android_tun()
            .listen(&socket.to_string_lossy(), 10808, 1500)
            .unwrap();
        let mut stop = std::pin::pin!(crate::api::runtime::handle_stop(axum::extract::State(
            server.clone()
        )));
        assert!(futures_util::poll!(&mut stop).is_pending());
        assert!(!server.proxy_manager().active());
        assert!(!manager.status().active);
        #[cfg(unix)]
        assert!(!socket.exists());
        let mut late = std::pin::pin!(server.attach_android_native_tun(-1, 1500));
        assert!(futures_util::poll!(&mut late).is_pending());
        drop(core_busy);
        let _ = stop.await.unwrap();
        assert!(late
            .await
            .unwrap_err()
            .contains("stopped before native tun attach"));
        assert!(!server.active_android_native_tun().0);
        assert!(!*server.subscribe_ws_shutdown().borrow());
    }

    #[tokio::test]
    async fn fail_open_shutdown_drains_ledger_and_detaches_before_core_stop() {
        let dir = tempfile::tempdir().unwrap();
        let server = isolated_runtime(dir.path());
        let orch = server.ensure_orchestrator();
        let core_busy = orch.op_mu.lock().await;
        let operation = server.op_mu.lock().await;
        server.ensure_traffic_ledger().record(12, 0, 0, 0);
        #[cfg(unix)]
        let socket = dir.path().join("tun.sock");
        #[cfg(unix)]
        server
            .ensure_android_tun()
            .listen(&socket.to_string_lossy(), 10808, 1500)
            .unwrap();
        let mut stop = std::pin::pin!(server.shutdown());
        assert!(futures_util::poll!(&mut stop).is_pending());
        // Even a late subscriber must see shutdown when no WebSocket was open.
        assert!(*server.subscribe_ws_shutdown().borrow());
        let records = server.store.list_traffic_buckets("hour", 0).unwrap();
        assert_eq!(records[0].proxy_up, 12);
        assert!(server.proxy_manager().active());
        drop(operation);
        assert!(futures_util::poll!(&mut stop).is_pending());
        assert!(!server.proxy_manager().active());
        #[cfg(unix)]
        assert!(!socket.exists());
        drop(core_busy);
        stop.await;
        let err = server.reconcile_runtime("", "", false).await.unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn topology_fingerprint_ignores_non_lb_latency_and_tracks_tun_generation() {
        let mut n1 = Node {
            id: "n1".into(),
            protocol: crate::config::Protocol::Trojan,
            address: "198.51.100.1".into(),
            port: 443,
            latency: 40,
            ..Default::default()
        };
        let mut n2 = Node {
            id: "n2".into(),
            protocol: crate::config::Protocol::Trojan,
            address: "198.51.100.2".into(),
            port: 443,
            latency: 50,
            ..Default::default()
        };
        let g_lb = Group {
            id: "glb".into(),
            name: "LB".into(),
            strategy: "loadbalance".into(),
            node_ids: vec!["n2".into()],
            ..Default::default()
        };
        let base_input = ApplyInput {
            nodes: vec![n1.clone(), n2.clone()],
            groups: vec![g_lb.clone()],
            android_tun_generation: 1,
            ..Default::default()
        };
        let fp_base = topology_fingerprint(&base_input, false, false, false);

        // Non-LB node probing timeout must NOT bust topology_fingerprint.
        n1.latency = -1;
        let non_lb_input = ApplyInput {
            nodes: vec![n1.clone(), n2.clone()],
            groups: vec![g_lb.clone()],
            android_tun_generation: 1,
            ..Default::default()
        };
        assert_eq!(
            fp_base,
            topology_fingerprint(&non_lb_input, false, false, false)
        );

        // Legacy domain_hash LB member probing timeout DOES change compiled shard membership.
        n2.latency = -1;
        let lb_input = ApplyInput {
            nodes: vec![n1.clone(), n2.clone()],
            groups: vec![g_lb.clone()],
            android_tun_generation: 1,
            ..Default::default()
        };
        assert_ne!(
            fp_base,
            topology_fingerprint(&lb_input, false, false, false)
        );

        // With native LB v2 enabled, LB member latency timeout and active_group_id hot-switch
        // must NOT bust topology_fingerprint.
        let v2_base = topology_fingerprint(&base_input, false, true, true);
        let v2_after_timeout = topology_fingerprint(&lb_input, false, true, true);
        assert_eq!(v2_base, v2_after_timeout);
        let mut v2_switched = lb_input.clone();
        v2_switched.active_group_id = "glb".into();
        assert_eq!(
            v2_base,
            topology_fingerprint(&v2_switched, false, true, true)
        );

        // Re-attaching a new Android TUN FD generation DOES force re-apply.
        let tun_gen_input = ApplyInput {
            nodes: vec![n1, n2],
            groups: vec![g_lb],
            android_tun_generation: 2,
            ..Default::default()
        };
        assert_ne!(
            topology_fingerprint(&lb_input, false, false, false),
            topology_fingerprint(&tun_gen_input, false, false, false)
        );
    }

    #[test]
    fn outbound_failure_line_filters_noise_and_keeps_real_errors() {
        assert!(!is_outbound_failure_line(
            "warn",
            "outbound/vless[node-1]: i/o timeout"
        ));
        assert!(!is_outbound_failure_line(
            "error",
            "inbound/mixed[mixed-in]: tls: bad certificate"
        ));
        assert!(!is_outbound_failure_line(
            "error",
            "dns: exchange failed for example.invalid: i/o timeout"
        ));
        assert!(!is_outbound_failure_line(
            "error",
            "outbound/vless[node-1]: read tcp: connection reset by peer"
        ));
        assert!(is_outbound_failure_line(
            "error",
            "outbound/vless[node-1]: dial tcp 1.2.3.4:443: i/o timeout"
        ));
        assert!(is_outbound_failure_line(
            "error",
            "outbound/load-balance[group-g1-lb]: all 3 attempts failed: dial tcp timeout"
        ));
    }
}
