// SPDX-License-Identifier: MPL-2.0

use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::api::backup::recover_backup;
use crate::api::ApiServer;
use crate::appconfig::AppConfig;
use crate::auth::{AuthManager, AuthOptions, MODE_ANDROID, MODE_DESKTOP, MODE_WEB};
use crate::fileutil::write_private;
use crate::installer::{is_ephemeral_mount_path, stage_ephemeral_core};
use crate::keyring::{KeyringOptions, KeyringStore};
use crate::orchestrator::resolve_binary;
use crate::storage::Store;
use crate::version::APP_VERSION;

pub fn resolve_runtime_mode(mode_flag: &str, desktop_flag: bool) -> Result<String, String> {
    let mut mode = mode_flag.trim().to_ascii_lowercase();
    if desktop_flag {
        if !mode.is_empty() && mode != MODE_WEB && mode != MODE_DESKTOP {
            return Err(format!("--desktop cannot be combined with --mode={mode}"));
        }
        mode = MODE_DESKTOP.to_string();
    }
    if mode.is_empty() {
        mode = MODE_WEB.to_string();
    }
    match mode.as_str() {
        MODE_WEB | MODE_DESKTOP | MODE_ANDROID => Ok(mode),
        _ => Err(format!(
            "unsupported --mode {mode:?} (expected web, desktop, or android)"
        )),
    }
}

fn abs_clean_path(p: &Path) -> PathBuf {
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in raw.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn user_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join("Library/Application Support"))
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("AppData")?;
        if appdata.is_empty() {
            return None;
        }
        Some(PathBuf::from(appdata))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg));
            }
        }
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join(".config"))
    }
}

pub fn resolve_desktop_keyring_account(mode: &str, db_path: &Path) -> String {
    if mode != MODE_DESKTOP {
        return mode.to_string();
    }
    let clean_db = abs_clean_path(db_path);
    if let Some(cfg_dir) = user_config_dir() {
        let default_db = abs_clean_path(&cfg_dir.join("prismray").join("prismray.db"));
        if clean_db == default_db {
            return "desktop".to_string();
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(clean_db.to_string_lossy().as_bytes());
    let sum = hasher.finalize();
    format!("desktop-{}", hex::encode(&sum[..8]))
}

pub fn resolve_native_core(lib_name: &str, override_dir: Option<&Path>) -> String {
    let dir = override_dir.map(|p| p.to_path_buf()).or_else(|| {
        std::env::var("PRISMRAY_NATIVE_LIB_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    let Some(dir) = dir else {
        return String::new();
    };
    let candidate = dir.join(lib_name);
    if candidate.is_file() {
        candidate.to_string_lossy().to_string()
    } else {
        String::new()
    }
}

pub fn is_persistent_core_file(p: &str) -> bool {
    let trimmed = p.trim();
    if trimmed.is_empty() || is_ephemeral_mount_path(trimmed) {
        return false;
    }
    Path::new(trimmed).is_file()
}

pub fn resolve_bundled_core(base_name: &str, extra_dirs: &[PathBuf]) -> String {
    let names: Vec<String> = if cfg!(target_os = "windows") {
        vec![format!("{base_name}.exe"), base_name.to_string()]
    } else {
        vec![base_name.to_string()]
    };
    let mut search_dirs: Vec<PathBuf> = extra_dirs.to_vec();
    if let Ok(mut exe) = std::env::current_exe() {
        if let Ok(resolved) = std::fs::canonicalize(&exe) {
            exe = resolved;
        }
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.to_path_buf());
            search_dirs.push(dir.join("cores"));
            search_dirs.push(dir.join("..").join("lib").join("prismray"));
        }
    }
    for dir in search_dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate.to_string_lossy().to_string();
            }
        }
    }
    String::new()
}

pub fn apply_oom_score_adj() {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::env::var("PRISMRAY_OOM_SCORE_ADJ") {
            let trimmed = raw.trim();
            if let Ok(adj) = trimmed.parse::<i32>() {
                if (-1000..=1000).contains(&adj) {
                    let _ = std::fs::write("/proc/self/oom_score_adj", adj.to_string());
                }
            }
        }
    }
}

pub struct SingleInstanceGuard {
    _file: File,
}

#[derive(Debug)]
pub enum InstanceLockError {
    AlreadyRunning,
    Io(String),
}

pub fn acquire_single_instance_lock(dir: &Path) -> Result<SingleInstanceGuard, InstanceLockError> {
    std::fs::create_dir_all(dir).map_err(|e| InstanceLockError::Io(e.to_string()))?;
    let lock_path = dir.join("backend.lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| InstanceLockError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(InstanceLockError::AlreadyRunning);
            }
            return Err(InstanceLockError::Io(err.to_string()));
        }
    }
    Ok(SingleInstanceGuard { _file: file })
}

#[derive(Debug, Clone)]
pub struct EmbeddedOptions {
    pub config_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub web_dir: Option<PathBuf>,
    pub mode: String,
    pub repair_db: bool,
    pub biometric_hmac_key: Option<Vec<u8>>,
    pub native_lib_dir: Option<PathBuf>,
    pub extra_core_search_dirs: Vec<PathBuf>,
    pub emit_stdout_ipc: bool,
    pub desktop_executable: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub tz_name: Option<String>,
    pub tz_offset_sec: Option<i32>,
}

impl Default for EmbeddedOptions {
    fn default() -> Self {
        Self {
            config_path: PathBuf::from("settings.json"),
            data_dir: None,
            web_dir: None,
            mode: MODE_DESKTOP.to_string(),
            repair_db: false,
            biometric_hmac_key: None,
            native_lib_dir: None,
            extra_core_search_dirs: Vec::new(),
            emit_stdout_ipc: false,
            desktop_executable: None,
            cache_dir: None,
            tz_name: None,
            tz_offset_sec: None,
        }
    }
}

pub struct EmbeddedHandle {
    pub url: String,
    pub token: String,
    pub mode: String,
    pub listen_addr: SocketAddr,
    pub bootstrap_token: Option<String>,
    pub server: Arc<ApiServer>,
    http_shutdown_tx: Option<oneshot::Sender<()>>,
    bg_cancel_tx: watch::Sender<bool>,
    server_task: Option<JoinHandle<Result<(), String>>>,
    bg_tasks: Vec<JoinHandle<()>>,
    _instance_lock: Option<SingleInstanceGuard>,
}

impl EmbeddedHandle {
    pub fn ipc_json(&self) -> String {
        serde_json::json!({
            "url": self.url,
            "token": self.token,
            "mode": self.mode,
        })
        .to_string()
    }

    pub async fn wait_server(&mut self) -> Result<(), String> {
        if let Some(handle) = self.server_task.as_mut() {
            // Keep ownership if select! switches to SIGTERM/stdin shutdown.
            let result = handle.await;
            self.server_task.take();
            match result {
                Ok(res) => res,
                Err(e) => Err(format!("server task join error: {e}")),
            }
        } else {
            Ok(())
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.bg_cancel_tx.send(true);
        // Stop accepting new requests now, but do not wait on HTTP drain
        // while proxy settings or firewall rules still redirect traffic.
        self.server.signal_ws_shutdown();
        if let Some(tx) = self.http_shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.server.stop_hub_and_flush_ledger();
        // Wait for in-flight applies before aborting background tasks. Cancelling
        // a launch before the orchestrator tracks its child can orphan a core.
        let _ = self.server.shutdown_cleanup().await;
        for t in self.bg_tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
        if let Some(handle) = self.server_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
        }
    }
}

pub enum StartOutcome {
    Running(EmbeddedHandle),
    Repaired { nodes: usize },
    AlreadyRunning,
}

fn find_in_path(name: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand.to_string_lossy().to_string());
        }
    }
    None
}

/// Initializes SQLite, Auth, Core paths, Orchestrator, background tasks, and binds the HTTP API server.
pub async fn start_embedded(opts: EmbeddedOptions) -> Result<StartOutcome, String> {
    apply_oom_score_adj();

    let mode = resolve_runtime_mode(&opts.mode, false)?;
    if mode != MODE_WEB && opts.web_dir.is_some() {
        return Err(format!("--web-dir is only valid in web mode (got {mode})"));
    }

    tracing::info!(version = APP_VERSION, mode = %mode, "starting PrismRay backend");

    let mut cfg = AppConfig::load(&opts.config_path)
        .map_err(|e| format!("failed to load config {}: {e}", opts.config_path.display()))?;
    tracing::info!(
        path = %opts.config_path.display(),
        listen = %cfg.listen_addr(),
        "configuration loaded"
    );

    let mut db_path = if !cfg.storage.database_path.trim().is_empty() {
        PathBuf::from(cfg.storage.database_path.trim())
    } else if !cfg.storage.nodes_file.trim().is_empty() {
        PathBuf::from(cfg.storage.nodes_file.trim())
    } else {
        PathBuf::from("prismray.db")
    };
    if !db_path.is_absolute() {
        if let Some(cfg_dir) = opts.config_path.parent() {
            if !cfg_dir.as_os_str().is_empty() && cfg_dir != Path::new(".") {
                db_path = cfg_dir.join(&db_path);
            }
        }
    }
    if let Some(ref rd) = opts.data_dir {
        if !rd.as_os_str().is_empty() {
            let abs_rd = abs_clean_path(rd);
            std::fs::create_dir_all(&abs_rd).map_err(|e| {
                format!(
                    "failed to create runtime data directory {}: {e}",
                    abs_rd.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&abs_rd, std::fs::Permissions::from_mode(0o700));
            }
            cfg.set_runtime_dir(abs_rd.to_string_lossy().into_owned());
            if !db_path.is_absolute() {
                db_path = abs_rd.join(&db_path);
            }
        }
    }
    db_path = abs_clean_path(&db_path);
    let db_path_str = db_path.to_string_lossy().to_string();
    cfg.storage.database_path = db_path_str.clone();
    cfg.storage.nodes_file = db_path_str.clone();

    let mut instance_lock = None;
    if mode == MODE_ANDROID || cfg!(target_os = "android") {
        if let Some(parent) = db_path.parent() {
            match acquire_single_instance_lock(parent) {
                Ok(guard) => instance_lock = Some(guard),
                Err(InstanceLockError::AlreadyRunning) => {
                    tracing::info!(
                        "another Android backend instance already holds backend.lock; exiting cleanly"
                    );
                    return Ok(StartOutcome::AlreadyRunning);
                }
                Err(InstanceLockError::Io(e)) => {
                    tracing::warn!(err = %e, "failed to acquire single-instance lock");
                }
            }
        }
    }

    recover_backup(&cfg).map_err(|e| format!("backup recovery failed: {e}"))?;

    let store = Arc::new(
        Store::open(&db_path)
            .map_err(|e| format!("failed to open sqlite store {}: {e}", db_path.display()))?,
    );
    tracing::info!(path = %store.path().display(), "sqlite database ready");

    match store.get_setting::<AppConfig>("app.settings") {
        Ok(Some(stored_cfg)) => {
            if cfg.sing_box.clash_api_secret.trim().is_empty()
                && !stored_cfg.sing_box.clash_api_secret.trim().is_empty()
            {
                cfg.sing_box.clash_api_secret = stored_cfg.sing_box.clash_api_secret;
            }
            store
                .put_setting("app.settings", &cfg)
                .map_err(|e| format!("failed to synchronize settings.json into sqlite: {e}"))?;
        }
        Ok(None) => {
            store
                .put_setting("app.settings", &cfg)
                .map_err(|e| format!("failed to initialize application settings: {e}"))?;
        }
        Err(e) => {
            return Err(format!(
                "failed to load application settings from sqlite: {e}"
            ));
        }
    }

    let mut sb_cfg_path = PathBuf::from(&cfg.sing_box.config_path);
    if !sb_cfg_path.is_absolute() {
        let rd = cfg.runtime_dir();
        if !rd.as_os_str().is_empty() && rd != Path::new(".") {
            sb_cfg_path = rd.join(&sb_cfg_path);
        }
    }

    let store_dir = store
        .path()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut kr = None;
    let mut appliance_key_path = None;
    if mode == MODE_DESKTOP || mode == MODE_ANDROID {
        kr = Some(KeyringStore::new(KeyringOptions {
            service: "io.prismray.devicekey".to_string(),
            account: resolve_desktop_keyring_account(&mode, store.path()),
            fallback_path: Some(store_dir.join(".device.key")),
            disable_os_keyring: mode == MODE_ANDROID || cfg!(target_os = "android"),
        }));
    } else if mode == MODE_WEB {
        appliance_key_path = Some(store_dir.join(".appliance.key"));
    }

    let bootstrap_override = std::env::var("PRISMRAY_BOOTSTRAP_TOKEN").unwrap_or_default();
    if let Some(ref desk_exe) = opts.desktop_executable {
        crate::autostart::set_desktop_executable_override(Some(
            desk_exe.to_string_lossy().into_owned(),
        ));
    }

    let auth_mgr = Arc::new(
        AuthManager::new(
            Arc::clone(&store),
            AuthOptions {
                mode: mode.clone(),
                keyring: kr,
                bootstrap_override,
                runtime_singbox_config_path: Some(sb_cfg_path),
                appliance_key_path,
                low_memory: None,
            },
        )
        .map_err(|e| format!("failed to initialize authentication (mode={mode}): {e}"))?,
    );

    if opts.repair_db {
        let count = store.list_nodes().len();
        tracing::info!(nodes = count, "database verification/repair complete");
        return Ok(StartOutcome::Repaired { nodes: count });
    }

    let native_dir = opts.native_lib_dir.as_deref();
    let is_android = mode == MODE_ANDROID || cfg!(target_os = "android");

    let mut xray_path = cfg.xray.binary_path.clone();
    if is_android {
        let native_xray = resolve_native_core("libxray.so", native_dir);
        if !native_xray.is_empty() {
            xray_path = native_xray.clone();
            let _ = store.put_setting("core.xray.active", &native_xray);
        }
    }
    if xray_path.trim().is_empty() {
        let native_xray = resolve_native_core("libxray.so", native_dir);
        if !native_xray.is_empty() {
            xray_path = native_xray;
        } else if let Ok(Some(saved)) = store.get_setting::<String>("core.xray.active") {
            if is_persistent_core_file(&saved) {
                xray_path = saved;
            }
        }
        if xray_path.trim().is_empty() {
            let bundled = resolve_bundled_core("xray", &opts.extra_core_search_dirs);
            if !bundled.is_empty() {
                xray_path = bundled;
            } else if let Ok(found) =
                resolve_binary("xray", "", "PRISMRAY_XRAY_BINARY", "libxray.so")
            {
                xray_path = found;
            } else if let Some(found) = find_in_path("xray") {
                xray_path = found;
            }
        }
    }
    if !is_android && is_ephemeral_mount_path(&xray_path) {
        let dd = cfg.data_dir();
        if let Ok(staged) = stage_ephemeral_core(&xray_path, &dd.to_string_lossy(), "xray") {
            tracing::info!(src = %xray_path, dst = %staged, "staged bundled xray core out of ephemeral mount");
            xray_path = staged;
        }
    }

    let mut singbox_path = cfg.sing_box.binary_path.clone();
    if is_android {
        let native_sb = resolve_native_core("libsingbox.so", native_dir);
        if !native_sb.is_empty() {
            singbox_path = native_sb.clone();
            let _ = store.put_setting("core.singbox.active", &native_sb);
        }
    }
    if singbox_path.trim().is_empty() {
        let native_sb = resolve_native_core("libsingbox.so", native_dir);
        if !native_sb.is_empty() {
            singbox_path = native_sb;
        } else if let Ok(Some(saved)) = store.get_setting::<String>("core.singbox.active") {
            if is_persistent_core_file(&saved) {
                singbox_path = saved;
            }
        }
        if singbox_path.trim().is_empty() {
            let bundled = resolve_bundled_core("sing-box", &opts.extra_core_search_dirs);
            if !bundled.is_empty() {
                singbox_path = bundled;
            } else if let Ok(found) =
                resolve_binary("sing-box", "", "PRISMRAY_SINGBOX_BINARY", "libsingbox.so")
            {
                singbox_path = found;
            } else if let Some(found) = find_in_path("sing-box") {
                singbox_path = found;
            }
        }
    }
    if !is_android && is_ephemeral_mount_path(&singbox_path) {
        let dd = cfg.data_dir();
        if let Ok(staged) = stage_ephemeral_core(&singbox_path, &dd.to_string_lossy(), "sing-box") {
            tracing::info!(src = %singbox_path, dst = %staged, "staged bundled sing-box core out of ephemeral mount");
            singbox_path = staged;
        }
    }

    let server = ApiServer::new(Arc::clone(&store), cfg.clone());
    server.set_auth(Arc::clone(&auth_mgr));
    server.set_mode(&mode);
    server.set_xray_path(&xray_path);
    server.set_singbox_path(&singbox_path);
    {
        let mut child_env = Vec::new();
        if let Some(ref cache_dir) = opts.cache_dir {
            let s = cache_dir.to_string_lossy().into_owned();
            if !s.trim().is_empty() {
                child_env.push(("TMPDIR".to_string(), s));
            }
        }
        if let Some(ref lib_dir) = opts.native_lib_dir {
            let s = lib_dir.to_string_lossy().into_owned();
            if !s.trim().is_empty() {
                child_env.push(("PRISMRAY_NATIVE_LIB_DIR".to_string(), s));
            }
        }
        if let Some(ref tz) = opts.tz_name {
            let trimmed = tz.trim();
            if !trimmed.is_empty() {
                child_env.push(("TZ".to_string(), trimmed.to_string()));
                child_env.push(("PRISMRAY_TZ_NAME".to_string(), trimmed.to_string()));
            }
        }
        if let Some(off) = opts.tz_offset_sec {
            child_env.push(("PRISMRAY_TZ_OFFSET_SEC".to_string(), off.to_string()));
        }
        if !child_env.is_empty() {
            server.ensure_orchestrator().set_child_extra_env(child_env);
        }
    }
    if let Some(ref key) = opts.biometric_hmac_key {
        server.set_biometric_hmac_key(key);
    }

    let mut effective_web_dir = opts.web_dir.clone();
    if mode == MODE_WEB && effective_web_dir.is_none() {
        if let Ok(mut exe) = std::env::current_exe() {
            if let Ok(resolved) = std::fs::canonicalize(&exe) {
                exe = resolved;
            }
            if let Some(dir) = exe.parent() {
                let candidate = dir.join("web");
                if candidate.join("index.html").is_file() {
                    effective_web_dir = Some(candidate);
                }
            }
        }
    }
    if let Some(ref wd) = effective_web_dir {
        server
            .set_web_dir(wd)
            .map_err(|e| format!("invalid web directory {}: {e}", wd.display()))?;
    }

    let mut ipc_token = String::new();
    if mode == MODE_DESKTOP || mode == MODE_ANDROID {
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        ipc_token = hex::encode(b);
        server.set_desktop_token(&ipc_token);
        if mode == MODE_ANDROID {
            server.set_ipc_path(
                store_dir
                    .join("runtime-ipc.json")
                    .to_string_lossy()
                    .to_string(),
            );
        }
    }

    server.set_settings_path(opts.config_path.to_string_lossy().to_string());

    let (initialized, _) = auth_mgr.status();
    let bootstrap_token = if !initialized {
        let tok = auth_mgr.bootstrap_token();
        tracing::info!(bootstrap_token = %tok, "first-run web initialization token ready");
        Some(tok)
    } else {
        None
    };

    if let Err(e) = server.restore_system_proxy() {
        tracing::warn!(err = %e, "system proxy recovery");
    }

    let listen_spec = if mode == MODE_DESKTOP || mode == MODE_ANDROID {
        "127.0.0.1:0".to_string()
    } else {
        cfg.listen_addr()
    };
    let listener = TcpListener::bind(&listen_spec)
        .await
        .map_err(|e| format!("failed to bind {listen_spec}: {e}"))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query bound local addr: {e}"))?;
    let url = format!("http://{listen_addr}/api");

    if mode == MODE_DESKTOP || mode == MODE_ANDROID {
        let payload = serde_json::json!({
            "url": url,
            "token": ipc_token,
            "mode": mode,
        });
        let ipc_path = server.ipc_path();
        if !ipc_path.is_empty() {
            if let Ok(raw) = serde_json::to_vec(&payload) {
                let _ = write_private(Path::new(&ipc_path), &raw);
            }
        }
        if opts.emit_stdout_ipc {
            if let Ok(line) = serde_json::to_string(&payload) {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
        }
    }

    let (bg_cancel_tx, bg_cancel_rx) = watch::channel(false);
    let mut bg_tasks = Vec::new();
    {
        let s = Arc::clone(&server);
        bg_tasks.push(tokio::spawn(async move {
            s.restore_last_session().await;
        }));
    }
    {
        let s = Arc::clone(&server);
        let rx = bg_cancel_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            s.run_maintenance(rx).await;
        }));
    }

    let (http_shutdown_tx, http_shutdown_rx) = oneshot::channel();
    let app = server
        .router()
        .into_make_service_with_connect_info::<SocketAddr>();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = http_shutdown_rx.await;
            })
            .await
            .map_err(|e| format!("HTTP control server failed: {e}"))
    });

    Ok(StartOutcome::Running(EmbeddedHandle {
        url,
        token: ipc_token,
        mode,
        listen_addr,
        bootstrap_token,
        server,
        http_shutdown_tx: Some(http_shutdown_tx),
        bg_cancel_tx,
        server_task: Some(server_task),
        bg_tasks,
        _instance_lock: instance_lock,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fail_open_shutdown_after_cancelled_server_wait() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("runtime.db")).unwrap());
        let mut cfg = AppConfig::default();
        cfg.set_runtime_dir(dir.path().to_string_lossy());
        let server = ApiServer::new(store, cfg);
        server.set_mode(MODE_ANDROID);
        let (http_shutdown_tx, http_shutdown_rx) = oneshot::channel();
        let (bg_cancel_tx, mut bg_cancel_rx) = watch::channel(false);
        let (drained, mut drained_rx) = oneshot::channel();
        let (applied, mut applied_rx) = oneshot::channel();
        let (ready, start) = oneshot::channel();
        let applying = server.clone();
        let background = tokio::spawn(async move {
            let _op = applying.op_mu.lock().await;
            ready.send(()).unwrap();
            bg_cancel_rx.changed().await.unwrap();
            applied.send(()).unwrap();
        });
        start.await.unwrap();
        let mut handle = EmbeddedHandle {
            url: String::new(),
            token: String::new(),
            mode: MODE_ANDROID.into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bootstrap_token: None,
            server,
            http_shutdown_tx: Some(http_shutdown_tx),
            bg_cancel_tx,
            server_task: Some(tokio::spawn(async move {
                http_shutdown_rx.await.unwrap();
                tokio::task::yield_now().await;
                drained.send(()).unwrap();
                Ok(())
            })),
            bg_tasks: vec![background],
            _instance_lock: None,
        };
        // The signal branch in prismray-server cancels wait_server().
        assert!(futures_util::poll!(Box::pin(handle.wait_server())).is_pending());
        handle.shutdown().await;
        applied_rx.try_recv().unwrap();
        drained_rx.try_recv().unwrap();
    }
}
