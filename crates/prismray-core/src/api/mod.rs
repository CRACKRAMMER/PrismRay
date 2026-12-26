// SPDX-License-Identifier: MPL-2.0

pub mod android_vpn;
pub mod auth;
pub mod backup;
pub mod capabilities;
pub mod groups;
pub mod nodes;
pub mod recovery;
pub mod routing;
pub mod runtime;
pub mod ssrf;
pub mod subscriptions;
pub mod tailscale;
pub mod telemetry;
pub mod tools;
pub mod tproxy;
pub mod web;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use rand::RngCore;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tower_http::limit::RequestBodyLimitLayer;

use crate::androidvpn::{AndroidVpnManager, TunBridge};
use crate::appconfig::AppConfig;
use crate::auth::{AuthManager, MODE_ANDROID, MODE_DESKTOP, MODE_WEB};
use crate::fileutil::write_private;
use crate::orchestrator::Orchestrator;
use crate::storage::Store;
use zeroize::Zeroizing;

use self::auth::{is_background_polling_route, SESSION_COOKIE_NAME};
use self::recovery::KillSwitchState;
use self::routing::{ResolvedNodeIpEntry, ACTIVE_PROFILE_SETTING_KEY, DEFAULT_PROFILE_ID};
use self::subscriptions::SubRetryState;
use self::telemetry::{ConnectionsHub, TrafficLedger, TrafficSplitTracker};
use self::web::{append_unique_origin, compute_runtime_origins, serve_web_asset, validate_web_dir};

pub const SECURITY_ALLOW_LAN_FETCH_SETTING_KEY: &str = "security.allow_lan_subscription_fetch";

/// Generates a random hex-suffixed ID matching Go's `newRandomID`.
pub fn new_random_id(prefix: &str) -> String {
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("{prefix}{}", hex::encode(b))
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self {
            status,
            message: msg.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }

    pub fn bad_gateway(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )],
            format!("{}\n", self.message),
        )
            .into_response()
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeStateSnapshot {
    pub active_node_id: String,
    pub active_group_id: String,
    pub tun_enabled: bool,
    pub tun_stack: String,
    pub want_running: bool,
    pub system_proxy_wanted: bool,
    pub listener_health: String,
    pub routing_mode: String,
}

pub struct RuntimeStateInner {
    pub active_node_id: String,
    pub active_group_id: String,
    pub active_profile_id: String,
    pub tun_enabled: bool,
    pub tun_stack: String,
    pub want_running: bool,
    pub system_proxy_wanted: bool,
    pub listener_health: String,
    pub cached_routing_mode: String,
    pub protect_path: String,
    pub owner_path: String,
    pub active_pinned_nic: String,
    pub active_net_topology_fp: String,
    pub started_at: Instant,
    pub last_multi_nic_check: Option<Instant>,
    pub last_ruleset_check: Option<Instant>,
    pub last_core_check: Option<Instant>,
    pub singbox_binary: String,
    pub xray_binary: String,
    pub settings_path: String,
    pub ipc_path: String,
    pub mode: String,
    pub desktop: bool,
    pub token: String,
    pub web_root: Option<PathBuf>,
}

pub struct ConfigInner {
    pub config: AppConfig,
    pub runtime_origins: Vec<String>,
}

#[derive(Default)]
pub struct BioState {
    pub hmac_key: Vec<u8>,
    pub challenges: HashMap<String, Instant>,
}

pub struct AndroidVpnState {
    pub manager: Option<Arc<AndroidVpnManager>>,
    pub tun_bridge: Option<Arc<TunBridge>>,
    pub tun_active: bool,
    pub tun_fd: i32,
    pub tun_mtu: i32,
    pub tun_generation: u64,
    pub netif_fingerprint: String,
}

impl Default for AndroidVpnState {
    fn default() -> Self {
        Self {
            manager: None,
            tun_bridge: None,
            tun_active: false,
            tun_fd: -1,
            tun_mtu: 0,
            tun_generation: 0,
            netif_fingerprint: String::new(),
        }
    }
}

pub struct AndroidTrafficState {
    pub pid: u32,
    pub tracker: TrafficSplitTracker,
}

impl Default for AndroidTrafficState {
    fn default() -> Self {
        Self {
            pid: 0,
            tracker: TrafficSplitTracker::new(Duration::from_secs(30)),
        }
    }
}

#[derive(Default)]
pub struct NodeIpCacheState {
    pub entries: HashMap<String, ResolvedNodeIpEntry>,
    pub compiled_node_ips: HashMap<String, HashSet<String>>,
    pub last_refresh: Option<Instant>,
}

#[derive(Default)]
pub struct FailState {
    pub node_fail_times: HashMap<String, Vec<Instant>>,
    pub node_fast_probe_at: HashMap<String, Instant>,
    pub group_fast_probe_at: HashMap<String, Instant>,
}

pub struct ApiServer {
    pub store: Arc<Store>,
    pub(crate) auth_mu: StdRwLock<Option<Arc<AuthManager>>>,
    pub(crate) state_mu: StdRwLock<RuntimeStateInner>,
    pub(crate) cfg_mu: StdRwLock<ConfigInner>,
    pub(crate) orch_mu: StdMutex<Option<Arc<Orchestrator>>>,
    probe_batches: StdMutex<HashMap<String, u64>>,
    pub(crate) op_mu: AsyncMutex<()>,
    pub(crate) core_mu: AsyncMutex<()>,
    pub(crate) outage_eval_mu: AsyncMutex<()>,
    pub(crate) rule_set_sync_mu: AsyncMutex<()>,
    pub(crate) sub_sync_mu: AsyncMutex<()>,
    pub(crate) ks_mu: StdRwLock<KillSwitchState>,
    pub(crate) routing_cache_mu: StdRwLock<Option<(u64, String, crate::ruleset::RoutingProfile)>>,
    pub(crate) migrated_remote_dns_once: AtomicBool,
    pub(crate) migrated_android_power_once: AtomicBool,
    pub(crate) fail_mu: StdMutex<FailState>,
    pub(crate) bio_mu: StdMutex<BioState>,
    pub(crate) android_vpn_mu: StdMutex<AndroidVpnState>,
    pub(crate) android_traffic_mu: StdMutex<AndroidTrafficState>,
    pub(crate) node_ip_cache_mu: StdRwLock<NodeIpCacheState>,
    pub(crate) sub_backoff_mu: StdMutex<HashMap<String, SubRetryState>>,
    pub(crate) last_health_mu: StdMutex<Option<Instant>>,
    pub(crate) ledger_mu: StdMutex<Option<Arc<TrafficLedger>>>,
    pub(crate) conn_hub_mu: StdMutex<Option<Arc<ConnectionsHub>>>,
    pub(crate) allow_lan_fetch: AtomicBool,
    pub(crate) desktop_tproxy_mounted: AtomicBool,
    pub(crate) router_tproxy_mounted: AtomicBool,
    pub(crate) reconciling: AtomicI32,
    pub(crate) auto_synced_rule_sets: AtomicBool,
    shutdown_tx_mu: StdMutex<Option<oneshot::Sender<()>>>,
    ws_shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl ApiServer {
    pub fn new(store: Arc<Store>, cfg: AppConfig) -> Arc<Self> {
        let mut allow_lan = false;
        if let Ok(Some(v)) = store.get_setting::<bool>(SECURITY_ALLOW_LAN_FETCH_SETTING_KEY) {
            allow_lan = v;
        }
        let active_profile_id = store
            .get_setting::<String>(ACTIVE_PROFILE_SETTING_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_PROFILE_ID.to_string());

        let active_node_id = store
            .get_setting::<String>("runtime.active_node_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let active_group_id = store
            .get_setting::<String>("runtime.active_group_id")
            .ok()
            .flatten()
            .unwrap_or_default();
        let tun_enabled = store
            .get_setting::<bool>("runtime.tun_enabled")
            .ok()
            .flatten()
            .unwrap_or(false);
        let tun_stack = store
            .get_setting::<String>("runtime.tun_stack")
            .ok()
            .flatten()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "system" | "gvisor" | "mixed"))
            .unwrap_or_default();
        let want_running = store
            .get_setting::<bool>("runtime.want_running")
            .ok()
            .flatten()
            .unwrap_or(false);
        let system_proxy_wanted = store
            .get_setting::<bool>("runtime.system_proxy_enabled")
            .ok()
            .flatten()
            .unwrap_or(false);

        let mut bio_state = BioState::default();
        if let Ok(raw_hex) = std::env::var("PRISMRAY_BIOMETRIC_HMAC_KEY") {
            let trimmed = raw_hex.trim();
            // Immediately scrub process-private HMAC secret from environment so child cores cannot inherit it.
            std::env::remove_var("PRISMRAY_BIOMETRIC_HMAC_KEY");
            if !trimmed.is_empty() {
                if let Ok(decoded) = hex::decode(trimmed) {
                    if decoded.len() >= 32 {
                        bio_state.hmac_key = decoded;
                    }
                }
            }
        }

        let singbox_binary = cfg.sing_box.binary_path.clone();
        let xray_binary = cfg.xray.binary_path.clone();

        let runtime_origins = compute_runtime_origins(&cfg.server.host, cfg.server.port as i32);

        let server = Arc::new(Self {
            store,
            auth_mu: StdRwLock::new(None),
            state_mu: StdRwLock::new(RuntimeStateInner {
                active_node_id,
                active_group_id,
                active_profile_id,
                tun_enabled,
                tun_stack,
                want_running,
                system_proxy_wanted,
                listener_health: String::new(),
                cached_routing_mode: String::new(),
                protect_path: String::new(),
                owner_path: String::new(),
                active_pinned_nic: String::new(),
                active_net_topology_fp: String::new(),
                started_at: Instant::now(),
                last_multi_nic_check: None,
                last_ruleset_check: None,
                last_core_check: None,
                singbox_binary,
                xray_binary,
                settings_path: String::new(),
                ipc_path: String::new(),
                mode: MODE_WEB.to_string(),
                desktop: false,
                token: String::new(),
                web_root: None,
            }),
            cfg_mu: StdRwLock::new(ConfigInner {
                config: cfg,
                runtime_origins,
            }),
            orch_mu: StdMutex::new(None),
            probe_batches: StdMutex::default(),
            op_mu: AsyncMutex::new(()),
            core_mu: AsyncMutex::new(()),
            outage_eval_mu: AsyncMutex::new(()),
            rule_set_sync_mu: AsyncMutex::new(()),
            sub_sync_mu: AsyncMutex::new(()),
            ks_mu: StdRwLock::new(KillSwitchState::default()),
            routing_cache_mu: StdRwLock::new(None),
            migrated_remote_dns_once: AtomicBool::new(false),
            migrated_android_power_once: AtomicBool::new(false),
            fail_mu: StdMutex::new(FailState::default()),
            bio_mu: StdMutex::new(bio_state),
            android_vpn_mu: StdMutex::new(AndroidVpnState::default()),
            android_traffic_mu: StdMutex::new(AndroidTrafficState::default()),
            node_ip_cache_mu: StdRwLock::new(NodeIpCacheState::default()),
            sub_backoff_mu: StdMutex::new(HashMap::new()),
            last_health_mu: StdMutex::new(None),
            ledger_mu: StdMutex::new(None),
            conn_hub_mu: StdMutex::new(None),
            allow_lan_fetch: AtomicBool::new(allow_lan),
            desktop_tproxy_mounted: AtomicBool::new(false),
            router_tproxy_mounted: AtomicBool::new(false),
            reconciling: AtomicI32::new(0),
            auto_synced_rule_sets: AtomicBool::new(false),
            shutdown_tx_mu: StdMutex::new(None),
            ws_shutdown_tx: tokio::sync::watch::channel(false).0,
        });
        let _ = server.ensure_orchestrator();
        server.wire_orchestrator_callbacks();
        server
    }

    pub fn set_auth(&self, auth: Arc<AuthManager>) {
        *self.auth_mu.write().unwrap() = Some(auth);
    }

    pub fn auth(&self) -> Option<Arc<AuthManager>> {
        self.auth_mu.read().unwrap().clone()
    }

    pub fn set_mode(&self, mode: &str) {
        let mut st = self.state_mu.write().unwrap();
        st.mode = mode.to_string();
        if mode == MODE_DESKTOP || mode == MODE_ANDROID {
            st.desktop = true;
        }
    }

    pub fn mode(&self) -> String {
        self.state_mu.read().unwrap().mode.clone()
    }

    pub fn is_desktop_mode(&self) -> bool {
        self.state_mu.read().unwrap().desktop
    }

    pub fn is_android_power_mode(&self) -> bool {
        if cfg!(target_os = "android") || self.mode() == MODE_ANDROID {
            return true;
        }
        self.auth()
            .map(|a| a.mode() == MODE_ANDROID)
            .unwrap_or(false)
    }

    pub fn set_desktop_token(&self, token: &str) {
        let mut st = self.state_mu.write().unwrap();
        st.token = token.to_string();
        st.desktop = true;
        if st.mode.is_empty() || st.mode == MODE_WEB {
            st.mode = MODE_DESKTOP.to_string();
        }
    }

    pub fn desktop_token(&self) -> String {
        self.state_mu.read().unwrap().token.clone()
    }

    pub fn set_ipc_path(&self, path: impl Into<String>) {
        self.state_mu.write().unwrap().ipc_path = path.into();
    }

    pub fn ipc_path(&self) -> String {
        self.state_mu.read().unwrap().ipc_path.clone()
    }

    pub fn set_settings_path(&self, path: impl Into<String>) {
        self.state_mu.write().unwrap().settings_path = path.into();
    }

    pub fn settings_path(&self) -> Option<PathBuf> {
        let p = self
            .state_mu
            .read()
            .unwrap()
            .settings_path
            .trim()
            .to_string();
        if p.is_empty() {
            None
        } else {
            Some(PathBuf::from(p))
        }
    }

    pub fn set_biometric_hmac_key(&self, key: &[u8]) {
        let mut bio = self.bio_mu.lock().unwrap();
        if key.is_empty() {
            bio.hmac_key.clear();
        } else {
            bio.hmac_key = key.to_vec();
        }
    }

    pub fn set_web_dir(&self, dir: &Path) -> Result<(), String> {
        let canonical = validate_web_dir(dir)?;
        self.state_mu.write().unwrap().web_root = Some(canonical);
        self.refresh_runtime_origins();
        Ok(())
    }

    pub fn web_root(&self) -> Option<PathBuf> {
        self.state_mu.read().unwrap().web_root.clone()
    }

    pub fn set_singbox_path(&self, path: &str) {
        let trimmed = path.trim().to_string();
        let xray = {
            let mut st = self.state_mu.write().unwrap();
            st.singbox_binary = trimmed.clone();
            st.xray_binary.clone()
        };
        self.ensure_orchestrator().set_binaries(&trimmed, &xray);
    }

    pub fn set_xray_path(&self, path: &str) {
        let trimmed = path.trim().to_string();
        let sb = {
            let mut st = self.state_mu.write().unwrap();
            st.xray_binary = trimmed.clone();
            st.singbox_binary.clone()
        };
        self.ensure_orchestrator().set_binaries(&sb, &trimmed);
    }

    pub fn singbox_binary(&self) -> String {
        self.state_mu.read().unwrap().singbox_binary.clone()
    }

    pub fn xray_binary(&self) -> String {
        self.state_mu.read().unwrap().xray_binary.clone()
    }

    pub fn set_android_socket_paths(&self, protect: &str, owner: &str) {
        let mut st = self.state_mu.write().unwrap();
        st.protect_path = protect.trim().to_string();
        st.owner_path = owner.trim().to_string();
    }

    pub fn config_snapshot(&self) -> Option<AppConfig> {
        Some(self.cfg_mu.read().unwrap().config.clone())
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.cfg_mu.read().unwrap().config.runtime_dir()
    }

    pub fn data_dir(&self) -> PathBuf {
        self.cfg_mu.read().unwrap().config.data_dir()
    }

    pub fn refresh_runtime_origins(&self) {
        let mut g = self.cfg_mu.write().unwrap();
        g.runtime_origins =
            compute_runtime_origins(&g.config.server.host, g.config.server.port as i32);
    }

    pub fn allowed_origins_list(&self) -> Vec<String> {
        let g = self.cfg_mu.read().unwrap();
        let mut out = Vec::new();
        for o in &g.config.server.allowed_origins {
            append_unique_origin(&mut out, o.clone());
        }
        for o in &g.runtime_origins {
            append_unique_origin(&mut out, o.clone());
        }
        out
    }

    pub fn origin_allowed_str(&self, origin: &str) -> bool {
        let trimmed = origin.trim();
        if trimmed.is_empty() {
            return true;
        }
        let g = self.cfg_mu.read().unwrap();
        g.config
            .server
            .allowed_origins
            .iter()
            .chain(g.runtime_origins.iter())
            .any(|o| o.trim().trim_end_matches('/') == trimmed)
    }

    pub fn origin_allowed(&self, headers: &axum::http::HeaderMap) -> bool {
        let Some(orig) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
            return true;
        };
        self.origin_allowed_str(orig)
    }

    pub fn runtime_state(&self) -> RuntimeStateSnapshot {
        let st = self.state_mu.read().unwrap();
        RuntimeStateSnapshot {
            active_node_id: st.active_node_id.clone(),
            active_group_id: st.active_group_id.clone(),
            tun_enabled: st.tun_enabled,
            tun_stack: st.tun_stack.clone(),
            want_running: st.want_running,
            system_proxy_wanted: st.system_proxy_wanted,
            listener_health: st.listener_health.clone(),
            routing_mode: st.cached_routing_mode.clone(),
        }
    }

    pub fn set_active_node_id(&self, id: &str) {
        self.state_mu.write().unwrap().active_node_id = id.to_string();
    }

    pub fn set_active_group_id(&self, id: &str) {
        self.state_mu.write().unwrap().active_group_id = id.to_string();
    }

    pub fn set_active_target(&self, node_id: &str, group_id: &str) {
        let mut st = self.state_mu.write().unwrap();
        st.active_node_id = node_id.to_string();
        st.active_group_id = group_id.to_string();
    }

    pub fn set_tun_enabled_state(&self, enabled: bool) {
        self.state_mu.write().unwrap().tun_enabled = enabled;
    }

    pub fn set_tun_stack_state(&self, stack: &str) {
        self.state_mu.write().unwrap().tun_stack = stack.to_string();
    }

    pub fn set_want_running_state(&self, want: bool) {
        self.state_mu.write().unwrap().want_running = want;
    }

    pub fn set_system_proxy_wanted_state(&self, want: bool) {
        self.state_mu.write().unwrap().system_proxy_wanted = want;
    }

    pub fn set_listener_health_state(&self, msg: &str) {
        self.state_mu.write().unwrap().listener_health = msg.to_string();
    }

    pub fn set_cached_routing_mode(&self, mode: &str) {
        self.state_mu.write().unwrap().cached_routing_mode = mode.trim().to_ascii_lowercase();
    }

    pub fn is_direct_routing_mode(&self) -> bool {
        let cached = self.state_mu.read().unwrap().cached_routing_mode.clone();
        if !cached.is_empty() {
            return cached == "direct";
        }
        self.routing_profile()
            .map(|p| p.mode.trim().eq_ignore_ascii_case("direct"))
            .unwrap_or(false)
    }

    pub fn persist_runtime_selection(&self, node_id: &str, group_id: &str, tun_enabled: bool) {
        self.set_active_target(node_id, group_id);
        self.set_tun_enabled_state(tun_enabled);
        let _ = self.store.put_setting("runtime.active_node_id", &node_id);
        let _ = self.store.put_setting("runtime.active_group_id", &group_id);
        let _ = self.store.put_setting("runtime.tun_enabled", &tun_enabled);
    }

    pub fn persist_want_running(&self, want: bool) {
        self.set_want_running_state(want);
        let _ = self.store.put_setting("runtime.want_running", &want);
    }

    pub fn persist_system_proxy_wanted(&self, want: bool) {
        self.set_system_proxy_wanted_state(want);
        let _ = self
            .store
            .put_setting("runtime.system_proxy_enabled", &want);
    }

    pub fn allow_lan_subscription_fetch(&self) -> bool {
        self.allow_lan_fetch.load(Ordering::Relaxed)
    }

    pub fn is_vault_locked(&self) -> bool {
        let Some(auth) = self.auth() else {
            return false;
        };
        let (initialized, unlocked) = auth.status();
        !initialized || !unlocked
    }

    pub fn effective_sudo_password(&self) -> Option<Zeroizing<Vec<u8>>> {
        if self.is_vault_locked() {
            return None;
        }
        let raw = self.store.get_secret("security.sudo_password").ok()??;
        if raw.is_empty() {
            None
        } else {
            Some(raw)
        }
    }

    pub fn mixed_proxy_host(&self) -> String {
        if let Some(cfg) = self.config_snapshot() {
            let h = cfg
                .sing_box
                .mixed_listen
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if !h.is_empty() && h != "0.0.0.0" && h != "::" && h != "*" {
                return h.to_string();
            }
        }
        "127.0.0.1".to_string()
    }

    pub fn safe_http_client(&self, timeout: Duration) -> Result<reqwest::Client, String> {
        ssrf::safe_http_client_with_policy(timeout, self.allow_lan_subscription_fetch())
    }

    pub fn safe_proxy_http_client(
        &self,
        timeout: Duration,
        proxy_port: i32,
    ) -> Result<reqwest::Client, String> {
        ssrf::safe_proxy_http_client_with_host_and_policy(
            timeout,
            &self.mixed_proxy_host(),
            proxy_port,
            self.allow_lan_subscription_fetch(),
        )
    }

    pub fn subscription_http_client(
        &self,
        timeout: Duration,
    ) -> Result<(reqwest::Client, bool), String> {
        let st = self.ensure_orchestrator().status();
        let mode = self
            .routing_profile()
            .ok()
            .map(|p| p.mode.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "rule".to_string());
        if st.running && st.mixed_port > 0 && mode != "direct" {
            Ok((self.safe_proxy_http_client(timeout, st.mixed_port)?, true))
        } else {
            Ok((self.safe_http_client(timeout)?, false))
        }
    }

    /// Builds the full Axum HTTP/WebSocket Router with CORS, CSRF, Auth, and per-route body limits.
    pub fn router(self: &Arc<Self>) -> Router {
        // 64 KiB body limit on auth routes (matching Go MaxBytesReader on /api/auth/*)
        let auth_routes = Router::new()
            .route("/api/auth/status", get(auth::handle_auth_status))
            .route("/api/auth/initialize", post(auth::handle_auth_initialize))
            .route("/api/auth/login", post(auth::handle_auth_login))
            .route("/api/auth/logout", post(auth::handle_auth_logout))
            .route("/api/auth/lock", post(auth::handle_auth_lock))
            .route(
                "/api/auth/lock-session",
                post(auth::handle_auth_lock_session),
            )
            .route("/api/auth/activity", post(auth::handle_auth_activity))
            .route("/api/auth/password-lock", post(auth::handle_password_lock))
            .route(
                "/api/auth/appliance-autounlock",
                post(auth::handle_appliance_auto_unlock),
            )
            .route("/api/auth/biometric", post(auth::handle_biometric_config))
            .route(
                "/api/auth/biometric-challenge",
                post(auth::handle_biometric_challenge),
            )
            .route(
                "/api/auth/biometric-unlock",
                post(auth::handle_biometric_unlock),
            )
            .route(
                "/api/auth/sudo-cache",
                put(auth::handle_put_sudo_cache).delete(auth::handle_delete_sudo_cache),
            )
            .layer(DefaultBodyLimit::max(64 * 1024))
            .layer(RequestBodyLimitLayer::new(64 * 1024));

        // 16 MiB body limit for backups & restores
        let backup_routes = Router::new()
            .route(
                "/api/backup",
                get(backup::handle_get_backup).post(backup::handle_post_backup),
            )
            .route("/api/backup/export", post(backup::handle_backup_export))
            .route("/api/restore", post(backup::handle_restore))
            .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
            .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024));

        // 512 MiB streaming body limit for Taildrop uploads
        let taildrop_send_routes = Router::new()
            .route(
                "/api/tailscale/taildrop/send",
                post(tailscale::handle_taildrop_send),
            )
            .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
            .layer(RequestBodyLimitLayer::new(512 * 1024 * 1024));

        // 4 MiB body limit for subscription imports
        let sub_import_routes = Router::new()
            .route(
                "/api/subscription/import",
                post(subscriptions::handle_import_subscription),
            )
            .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
            .layer(RequestBodyLimitLayer::new(4 * 1024 * 1024));

        // 2 MiB default body limit for all standard API endpoints
        let standard_routes = Router::new()
            // Security policies
            .route(
                "/api/security/policy",
                get(auth::handle_get_security_policy).put(auth::handle_put_security_policy),
            )
            .route(
                "/api/security/session-policy",
                get(auth::handle_get_session_policy).put(auth::handle_put_session_policy),
            )
            // Core binaries, diagnostics, settings, network
            .route("/api/app/update-check", get(tools::handle_app_update_check))
            .route(
                "/api/cores",
                get(tools::handle_get_cores).post(tools::handle_post_cores),
            )
            .route("/api/cores/ensure", post(tools::handle_ensure_cores))
            .route("/api/xray/download", post(tools::handle_download_xray))
            .route("/api/logs/export", get(telemetry::handle_log_export))
            .route(
                "/api/tun",
                get(runtime::handle_get_tun).put(runtime::handle_put_tun),
            )
            .route("/api/tun/privilege", get(runtime::handle_tun_privilege))
            .route("/api/tun/authorize", post(runtime::handle_tun_authorize))
            // Android VPN
            .route(
                "/api/vpn/android/status",
                get(android_vpn::handle_android_vpn_status),
            )
            .route(
                "/api/vpn/android/telemetry",
                get(android_vpn::handle_android_vpn_telemetry),
            )
            .route(
                "/api/vpn/android/tailscale/status",
                get(android_vpn::handle_android_tailscale_status),
            )
            .route(
                "/api/vpn/android/tailscale/toggle",
                post(android_vpn::handle_android_tailscale_toggle),
            )
            .route(
                "/api/vpn/android/start",
                post(android_vpn::handle_android_vpn_start),
            )
            .route(
                "/api/vpn/android/stop",
                post(android_vpn::handle_android_vpn_stop),
            )
            .route(
                "/api/vpn/android/dns",
                post(android_vpn::handle_android_vpn_dns),
            )
            .route(
                "/api/vpn/android/error",
                post(android_vpn::handle_android_vpn_error),
            )
            // Health, system proxy, autostart, settings, interfaces
            .route(
                "/api/health-settings",
                get(recovery::handle_get_health_settings).put(recovery::handle_put_health_settings),
            )
            .route(
                "/api/system-proxy",
                get(runtime::handle_get_system_proxy).put(runtime::handle_put_system_proxy),
            )
            .route(
                "/api/autostart",
                get(runtime::handle_get_autostart).put(runtime::handle_put_autostart),
            )
            .route(
                "/api/settings",
                get(tools::handle_get_settings).put(tools::handle_put_settings),
            )
            .route(
                "/api/network/interfaces",
                get(tools::handle_network_interfaces),
            )
            // Transparent proxy (OpenWrt & Linux Desktop)
            .route(
                "/api/router/tproxy",
                get(tproxy::handle_get_router_tproxy).put(tproxy::handle_put_router_tproxy),
            )
            .route(
                "/api/router/tproxy/toggle",
                post(tproxy::handle_router_tproxy_toggle),
            )
            .route(
                "/api/router/tproxy/reload",
                post(tproxy::handle_router_tproxy_reload),
            )
            .route(
                "/api/router/tproxy/hwnat",
                post(tproxy::handle_router_tproxy_hwnat),
            )
            .route("/api/diagnostics", get(tools::handle_diagnostics))
            .route("/api/diagnostics/dns", post(tools::handle_diagnostics_dns))
            // Routing, profiles, Tailscale, rule-sets, preferences
            .route(
                "/api/routing",
                get(routing::handle_get_routing).put(routing::handle_put_routing),
            )
            .route(
                "/api/routing/simulate",
                post(routing::handle_routing_simulate),
            )
            .route(
                "/api/profiles",
                get(routing::handle_get_profiles).post(routing::handle_post_profiles),
            )
            .route(
                "/api/profiles/{id}",
                put(routing::handle_put_profile).delete(routing::handle_delete_profile),
            )
            .route(
                "/api/profiles/{id}/activate",
                post(routing::handle_activate_profile),
            )
            .route(
                "/api/tailscale",
                get(tailscale::handle_get_tailscale).put(tailscale::handle_put_tailscale),
            )
            .route(
                "/api/tailscale/reset-state",
                post(tailscale::handle_tailscale_reset_state),
            )
            .route(
                "/api/tailscale/exit-node",
                post(tailscale::handle_tailscale_exit_node),
            )
            .route(
                "/api/tailscale/ping",
                post(tailscale::handle_tailscale_ping),
            )
            .route(
                "/api/tailscale/logout",
                post(tailscale::handle_tailscale_logout),
            )
            .route(
                "/api/tailscale/taildrop/inbox",
                get(tailscale::handle_taildrop_inbox),
            )
            .route(
                "/api/tailscale/taildrop/file/{name}",
                get(tailscale::handle_taildrop_file).delete(tailscale::handle_taildrop_file),
            )
            .route(
                "/api/rulesets",
                get(routing::handle_get_rulesets).post(routing::handle_post_rulesets),
            )
            .route("/api/rulesets/{id}", delete(routing::handle_delete_ruleset))
            .route("/api/rulesets/sync", post(routing::handle_sync_rulesets))
            .route(
                "/api/rulesets/restore-builtins",
                post(routing::handle_restore_builtin_rulesets),
            )
            .route(
                "/api/preferences",
                get(routing::handle_get_preferences).put(routing::handle_put_preferences),
            )
            // Process & runtime lifecycle
            .route(
                "/api/process/connect",
                post(runtime::handle_connect_or_apply),
            )
            .route("/api/process/start", post(runtime::handle_start))
            .route("/api/process/stop", post(runtime::handle_stop))
            .route("/api/process/restart", post(runtime::handle_restart))
            .route("/api/process/status", get(runtime::handle_status))
            // Telemetry & Clash connections
            .route("/api/logs", get(telemetry::handle_logs))
            .route("/api/traffic", get(telemetry::handle_traffic))
            .route(
                "/api/traffic/history",
                get(telemetry::handle_get_traffic_history)
                    .delete(telemetry::handle_delete_traffic_history),
            )
            .route(
                "/api/connections",
                get(telemetry::handle_get_connections)
                    .delete(telemetry::handle_delete_all_connections),
            )
            .route(
                "/api/connections/{id}",
                delete(telemetry::handle_delete_connection),
            )
            // Config endpoints
            .route("/api/config/apply", post(runtime::handle_connect_or_apply))
            .route("/api/config/server", get(runtime::handle_get_server_config))
            .route("/api/config/compiled", get(runtime::handle_compiled_config))
            // Nodes, tabs, groups, latency probes
            .route(
                "/api/nodes",
                get(nodes::handle_list_nodes).post(nodes::handle_add_node),
            )
            .route(
                "/api/nodes/batch",
                post(nodes::handle_batch_nodes).patch(nodes::handle_batch_nodes),
            )
            .route("/api/nodes/probe", post(nodes::handle_probe_nodes))
            .route(
                "/api/nodes/{id}",
                put(nodes::handle_update_node).delete(nodes::handle_delete_node),
            )
            .route("/api/nodes/{id}/uri", get(nodes::handle_node_uri))
            .route("/api/nodes/{id}/probe", post(nodes::handle_node_health))
            .route("/api/nodes/{id}/ping", post(nodes::handle_ping_node))
            .route("/api/nodes/{id}/health", post(nodes::handle_node_health))
            .route(
                "/api/node-tabs",
                get(nodes::handle_get_node_tabs).put(nodes::handle_put_node_tabs),
            )
            .route(
                "/api/groups",
                get(groups::handle_get_groups).post(groups::handle_post_groups),
            )
            .route("/api/groups/reorder", put(groups::handle_reorder_groups))
            .route(
                "/api/groups/{id}",
                put(groups::handle_put_group).delete(groups::handle_delete_group),
            )
            .route("/api/groups/{id}/probe", post(groups::handle_group_probe))
            .route("/api/groups/{id}/select", put(groups::handle_group_select))
            // Subscriptions
            .route(
                "/api/subscriptions",
                get(subscriptions::handle_get_subscriptions)
                    .post(subscriptions::handle_post_subscriptions),
            )
            .route(
                "/api/subscriptions/refresh-all",
                post(subscriptions::handle_refresh_all_subscriptions),
            )
            .route(
                "/api/subscriptions/{id}",
                put(subscriptions::handle_put_subscription)
                    .delete(subscriptions::handle_delete_subscription),
            )
            .route(
                "/api/subscriptions/{id}/refresh",
                post(subscriptions::handle_refresh_subscription),
            )
            // Listeners
            .route(
                "/api/listeners",
                get(nodes::handle_list_listeners).post(nodes::handle_add_listener),
            )
            .route("/api/listeners/apply", post(nodes::handle_apply_listeners))
            .route(
                "/api/listeners/{id}",
                put(nodes::handle_update_listener).delete(nodes::handle_delete_listener),
            )
            .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
            .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024));

        Router::new()
            .merge(auth_routes)
            .merge(backup_routes)
            .merge(taildrop_send_routes)
            .merge(sub_import_routes)
            .merge(standard_routes)
            .fallback(web_fallback_handler)
            .layer(DefaultBodyLimit::disable())
            .layer(middleware::from_fn_with_state(
                Arc::clone(self),
                auth_csrf_middleware,
            ))
            .layer(middleware::from_fn_with_state(
                Arc::clone(self),
                cors_middleware,
            ))
            .with_state(Arc::clone(self))
    }

    /// Binds to `addr` (or configured listen address when empty) and starts serving until
    /// `trigger_shutdown()` is called or `shutdown_rx` resolves.
    pub async fn start_with_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown_rx: oneshot::Receiver<()>,
    ) -> Result<(), String> {
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read listener addr: {e}"))?;
        if self.is_desktop_mode() {
            let payload = serde_json::json!({
                "url": format!("http://{local_addr}/api"),
                "token": self.desktop_token(),
                "mode": self.mode(),
            });
            let ipc_path = self.ipc_path();
            if !ipc_path.is_empty() {
                if let Ok(raw) = serde_json::to_vec(&payload) {
                    let _ = write_private(Path::new(&ipc_path), &raw);
                }
            }
            if let Ok(line) = serde_json::to_string(&payload) {
                println!("{line}");
            }
        }
        let app = self
            .router()
            .into_make_service_with_connect_info::<SocketAddr>();
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(|e| format!("HTTP server error: {e}"))
    }

    /// Convenience entrypoint mirroring Go `Server.Start(addr)`.
    pub async fn start(self: &Arc<Self>, addr: &str) -> Result<(), String> {
        let listen_addr = if addr.trim().is_empty() {
            self.config_snapshot()
                .map(|c| c.listen_addr())
                .unwrap_or_else(|| "127.0.0.1:8080".to_string())
        } else {
            addr.trim().to_string()
        };
        let listener = TcpListener::bind(&listen_addr)
            .await
            .map_err(|e| format!("bind {listen_addr}: {e}"))?;
        let (tx, rx) = oneshot::channel();
        *self.shutdown_tx_mu.lock().unwrap() = Some(tx);
        self.start_with_listener(listener, rx).await
    }

    pub fn subscribe_ws_shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.ws_shutdown_tx.subscribe()
    }

    pub fn signal_ws_shutdown(&self) {
        // Keep the terminal state even if a WebSocket subscribes just after
        // shutdown, or no receivers were connected when it was signalled.
        self.ws_shutdown_tx.send_replace(true);
    }

    fn shutting_down(&self) -> bool {
        *self.ws_shutdown_tx.borrow()
    }

    fn check_runtime_available(&self) -> Result<(), ApiError> {
        if self.shutting_down() {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend shutting down",
            ));
        }
        Ok(())
    }

    /// Signals WebSocket/HTTP shutdown, flushes telemetry ledger, and runs Fail-Open teardown.
    pub async fn shutdown(&self) {
        self.signal_ws_shutdown();
        if let Some(tx) = self.shutdown_tx_mu.lock().unwrap().take() {
            let _ = tx.send(());
        }
        self.stop_hub_and_flush_ledger();
        let _ = self.shutdown_cleanup().await;
    }

    /// Tears down transparent firewall rules and system proxy FIRST (Fail-Open while sing-box
    /// is still alive), then stops managed proxy cores and cleans stale TUN routes/DNS.
    pub async fn shutdown_cleanup(&self) -> Result<(), String> {
        // Finish any in-flight apply before detaching its listeners/routes.
        let _op = self.op_mu.lock().await;
        self.stop_android_tun_bridge();
        self.stop_core_and_cleanup_routes(true).await
    }
}

async fn web_fallback_handler(State(s): State<Arc<ApiServer>>, req: Request<Body>) -> Response {
    let Some(root) = s.web_root() else {
        return ApiError::not_found("404 page not found").into_response();
    };
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let path = req.uri().path();
    if path.starts_with("/api/") || path == "/api" {
        return ApiError::not_found("404 page not found").into_response();
    }
    serve_web_asset(&root, path).await
}

async fn cors_middleware(
    State(s): State<Arc<ApiServer>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());

    if let Some(ref orig) = origin {
        if !orig.is_empty() && !s.origin_allowed_str(orig) {
            return ApiError::new(StatusCode::FORBIDDEN, "origin not allowed").into_response();
        }
    }

    let is_options = req.method() == Method::OPTIONS;
    let mut resp = if is_options {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    if let Some(orig) = origin {
        if !orig.is_empty() {
            if let Ok(hv) = HeaderValue::from_str(&orig) {
                let h = resp.headers_mut();
                h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
                h.insert(header::VARY, HeaderValue::from_static("Origin"));
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    HeaderValue::from_static("true"),
                );
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
                );
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static(
                        "Content-Type, Authorization, X-Backup-Passphrase, X-PrismRay-CSRF",
                    ),
                );
            }
        }
    }
    resp
}

async fn auth_csrf_middleware(
    State(s): State<Arc<ApiServer>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    let method = req.method().clone();
    let headers = req.headers();

    let trusted_desktop = s.desktop_trusted_request(headers, &path, query.as_deref());
    let is_local_ipc_mode = !s.desktop_token().is_empty();
    let auth_mgr = s.auth();

    // Defense-in-depth against cross-port same-host CSRF on HTTP LAN routers:
    // Any browser/cookie mutating request in Web mode must present X-PrismRay-CSRF: 1.
    if auth_mgr.is_some()
        && !is_local_ipc_mode
        && path.starts_with("/api/")
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        let has_session_cookie = auth::extract_cookie(headers, SESSION_COOKIE_NAME).is_some();
        let has_browser_header = headers.contains_key(header::ORIGIN)
            || headers.contains_key(header::REFERER)
            || headers.contains_key("sec-fetch-site");
        if has_session_cookie || has_browser_header {
            let csrf_ok = headers
                .get("x-prismray-csrf")
                .and_then(|v| v.to_str().ok())
                .map(|v| v == "1")
                .unwrap_or(false);
            if !csrf_ok {
                return ApiError::new(StatusCode::FORBIDDEN, "missing CSRF confirmation header")
                    .into_response();
            }
        }
    }

    let is_biometric_auth_route =
        path == "/api/auth/biometric-challenge" || path == "/api/auth/biometric-unlock";
    let is_public_auth_route = path == "/api/auth/status"
        || (matches!(
            path.as_str(),
            "/api/auth/initialize" | "/api/auth/login" | "/api/auth/logout"
        ) && (!is_local_ipc_mode || trusted_desktop))
        || (is_biometric_auth_route && is_local_ipc_mode && trusted_desktop);

    if !path.starts_with("/api/") || is_public_auth_route {
        return next.run(req).await;
    }

    if let Some(auth) = auth_mgr {
        let (initialized, unlocked) = auth.status();
        if !initialized {
            return ApiError::new(StatusCode::PRECONDITION_REQUIRED, "initialization required")
                .into_response();
        }
        if !unlocked {
            return ApiError::new(StatusCode::LOCKED, "configuration is locked").into_response();
        }
        // Android native VpnService & widget background IPC callbacks must keep operating while UI is locked.
        let is_android_runtime = s.mode() == MODE_ANDROID || auth.mode() == MODE_ANDROID;
        let allow_android_bg = trusted_desktop
            && is_android_runtime
            && (path.starts_with("/api/vpn/android/")
                || (method == Method::GET && path == "/api/process/status"));
        if !allow_android_bg {
            let count_activity = !is_background_polling_route(&method, &path);
            if !s.request_authenticated_with_activity(
                headers,
                &path,
                query.as_deref(),
                count_activity,
            ) {
                return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            }
        }
    } else if is_local_ipc_mode && !trusted_desktop {
        return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }

    next.run(req).await
}
