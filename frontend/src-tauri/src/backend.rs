// SPDX-License-Identifier: MPL-2.0
#[cfg(not(target_os = "android"))]
use std::sync::OnceLock;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, Once},
    time::Duration,
};
use tauri::Manager;

#[cfg(not(target_os = "android"))]
use prismray_core::{
    auth::MODE_DESKTOP,
    embedded::{start_embedded, EmbeddedHandle, EmbeddedOptions, StartOutcome},
};

#[cfg(not(target_os = "android"))]
static DESKTOP_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static LOG_INIT: Once = Once::new();

#[cfg(not(target_os = "android"))]
fn desktop_runtime() -> &'static tokio::runtime::Runtime {
    DESKTOP_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("create Desktop Tokio runtime")
    })
}

fn init_logging_once() {
    LOG_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    });
}

// Serialize start, update preparation and final exit without holding the
// connection mutex while waiting for the startup thread or backend cleanup.
#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct DesktopLifecycle {
    startup: Option<std::thread::JoinHandle<()>>,
    exiting: bool,
}

pub struct Backend {
    #[cfg(not(target_os = "android"))]
    lifecycle: Arc<Mutex<DesktopLifecycle>>,
    #[cfg(not(target_os = "android"))]
    pub handle: Option<EmbeddedHandle>,
    pub connection: Option<serde_json::Value>,
    pub data_dir: Option<PathBuf>,
    pub biometric_hmac_key: [u8; 32],
    pub error: String,
    pub stopping: bool,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            #[cfg(not(target_os = "android"))]
            lifecycle: Default::default(),
            #[cfg(not(target_os = "android"))]
            handle: None,
            connection: None,
            data_dir: None,
            biometric_hmac_key: generate_hmac_key(),
            error: String::new(),
            stopping: false,
        }
    }
}

pub type State = Arc<Mutex<Backend>>;

fn generate_hmac_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut key).is_ok() {
                return key;
            }
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                key.as_mut_ptr(),
                key.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return key;
        }
    }
    // Defensive fallback if OS RNG is unavailable in a restricted sandbox.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    for chunk in key.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.write_u128(d.as_nanos());
        }
        let bytes = h.finish().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    key
}

pub fn biometric_hmac_key_bytes(state: &State) -> Result<[u8; 32], String> {
    state
        .lock()
        .map(|s| s.biometric_hmac_key)
        .map_err(|_| "biometric HMAC state lock poisoned".to_string())
}

#[tauri::command]
pub async fn backend_connection(
    state: tauri::State<'_, State>,
) -> Result<serde_json::Value, String> {
    wait_for_connection(&state, Duration::from_secs(20)).await
}

// Cold starts can outlast the first WebView paint. Keep one IPC request open,
// releasing the shared mutex between checks so the startup thread can publish.
async fn wait_for_connection(
    state: &State,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(connection) = current_connection(state)? {
            return Ok(connection);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("backend_start_timeout".into());
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
    }
}

fn current_connection(state: &State) -> Result<Option<serde_json::Value>, String> {
    #[cfg(target_os = "android")]
    {
        if let Some(raw) = crate::android_jni::android_core_ipc_json() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Ok(mut s) = state.lock() {
                    s.connection = Some(val.clone());
                    s.error.clear();
                }
                return Ok(Some(val));
            }
        }
    }
    let s = state.lock().map_err(|e| e.to_string())?;
    if s.stopping {
        return Err("backend_stopping".into());
    }
    if !s.error.is_empty() {
        return Err(s.error.clone());
    }
    Ok(s.connection.clone())
}

#[cfg(all(test, not(target_os = "android")))]
mod startup_tests {
    use super::*;

    #[test]
    fn update_waits_for_startup_and_exit_is_terminal() {
        let state = State::default();
        let lifecycle = state.lock().unwrap().lifecycle.clone();
        let (release, wait) = std::sync::mpsc::channel();
        let starting = state.clone();
        lifecycle.lock().unwrap().startup = Some(std::thread::spawn(move || {
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            let mut backend = starting.lock().unwrap();
            assert!(backend.stopping);
            backend.error = "startup finished".into();
        }));
        let stopping = state.clone();
        let update = std::thread::spawn(move || stop_desktop(&stopping, false));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !state.lock().unwrap().stopping {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(lifecycle.try_lock().is_err());
        release.send(()).unwrap();
        update.join().unwrap();
        assert_eq!(state.lock().unwrap().error, "startup finished");
        assert!(!lifecycle.lock().unwrap().exiting);
        stop(&state);
        stop_desktop(&state, false);
        assert!(lifecycle.lock().unwrap().exiting);
    }

    #[test]
    fn cold_start_waits_for_publication_without_blocking_the_writer() {
        desktop_runtime().block_on(async {
            let state = State::default();
            let pending = wait_for_connection(&state, Duration::from_secs(2));
            tokio::pin!(pending);
            assert!(tokio::time::timeout(Duration::from_millis(5), &mut pending)
                .await
                .is_err());
            let ready = serde_json::json!({"mode": "desktop"});
            state.try_lock().unwrap().connection = Some(ready.clone());
            assert_eq!(pending.await, Ok(ready));
        });
    }

    #[test]
    fn pending_times_out_but_failure_stop_and_retry_are_immediate() {
        desktop_runtime().block_on(async {
            let state = State::default();
            let check = || wait_for_connection(&state, Duration::ZERO);
            assert_eq!(check().await.unwrap_err(), "backend_start_timeout");
            state.lock().unwrap().error = "startup failed".into();
            assert_eq!(check().await.unwrap_err(), "startup failed");
            let ready = serde_json::json!({"mode": "desktop"});
            {
                let mut backend = state.lock().unwrap();
                backend.error.clear();
                backend.connection = Some(ready.clone());
            }
            assert_eq!(check().await, Ok(ready));
            state.lock().unwrap().stopping = true;
            assert_eq!(check().await.unwrap_err(), "backend_stopping");
        });
    }
}

#[cfg(target_os = "android")]
fn detect_android_timezone() -> (Option<String>, Option<i32>) {
    use std::process::Command;
    let tz_name = Command::new("/system/bin/getprop")
        .arg("persist.sys.timezone")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let offset_sec = Command::new("/system/bin/date")
        .arg("+%z")
        .output()
        .or_else(|_| Command::new("date").arg("+%z").output())
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if raw.len() == 5 && (raw.starts_with('+') || raw.starts_with('-')) {
                let sign = if raw.starts_with('-') { -1 } else { 1 };
                let hours: i32 = raw[1..3].parse().ok()?;
                let mins: i32 = raw[3..5].parse().ok()?;
                Some(sign * (hours * 3600 + mins * 60))
            } else {
                None
            }
        });
    (tz_name, offset_sec)
}

#[cfg(target_os = "android")]
fn find_android_native_lib_dir() -> Result<PathBuf, String> {
    let maps = std::fs::read_to_string("/proc/self/maps")
        .map_err(|e| format!("failed to read /proc/self/maps: {}", e))?;
    for line in maps.lines() {
        if let Some(idx) = line.find('/') {
            let path_str = line[idx..].trim();
            if path_str.ends_with("/libfrontend_lib.so") {
                if let Some(parent) = std::path::Path::new(path_str).parent() {
                    return Ok(parent.to_path_buf());
                }
            }
        }
    }
    Err("unable to locate nativeLibraryDir from /proc/self/maps".into())
}

#[cfg(not(target_os = "android"))]
fn desktop_core_search_dirs(app: &tauri::AppHandle) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("cores"));
            dirs.push(parent.join("..").join("Resources"));
            dirs.push(parent.join("..").join("lib").join("prismray"));
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        dirs.push(res_dir);
    }
    #[cfg(target_os = "linux")]
    {
        dirs.push(PathBuf::from("/usr/lib/prismray"));
    }
    dirs
}

pub fn start(app: &tauri::AppHandle, state: State) -> Result<(), Box<dyn std::error::Error>> {
    init_logging_once();

    #[cfg(target_os = "android")]
    {
        let data_dir = app.path().app_data_dir()?;
        std::fs::create_dir_all(&data_dir)?;
        let cache_dir = app
            .path()
            .app_cache_dir()
            .unwrap_or_else(|_| data_dir.join("tmp"));
        let _ = std::fs::create_dir_all(&cache_dir);
        let native_dir = find_android_native_lib_dir().ok();
        {
            let mut s = state.lock().unwrap();
            s.data_dir = Some(data_dir.clone());
        }
        std::thread::spawn(move || {
            let (tz_name, tz_offset) = crate::android_jni::cached_android_timezone()
                .unwrap_or_else(detect_android_timezone);
            match crate::android_jni::ensure_android_core(
                data_dir,
                Some(cache_dir),
                native_dir,
                tz_name,
                tz_offset,
            ) {
                Ok(conn) => {
                    if let Ok(mut s) = state.lock() {
                        s.connection = Some(conn);
                        s.error.clear();
                    }
                }
                Err(err) => {
                    eprintln!("Android in-process core startup failed: {err}");
                    if let Ok(mut s) = state.lock() {
                        s.error = format!("后台启动失败: {err}");
                        s.connection = None;
                    }
                }
            }
        });
        return Ok(());
    }

    #[cfg(not(target_os = "android"))]
    {
        let lifecycle = state.lock().unwrap().lifecycle.clone();
        let mut lifecycle = lifecycle.lock().unwrap();
        if lifecycle.exiting
            || lifecycle.startup.as_ref().is_some_and(|t| !t.is_finished())
            || state.lock().unwrap().handle.is_some()
        {
            return Ok(());
        }
        let cfg_dir = app.path().config_dir()?.join("prismray");
        let run_dir = app.path().local_data_dir()?.join("prismray");
        std::fs::create_dir_all(&cfg_dir)?;
        std::fs::create_dir_all(&run_dir)?;
        let config_path = cfg_dir.join("settings.json");
        let extra_dirs = desktop_core_search_dirs(app);
        let hmac_key = biometric_hmac_key_bytes(&state)
            .map_err(std::io::Error::other)?
            .to_vec();

        let desktop_executable = std::env::var("APPIMAGE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::current_exe().ok());

        {
            let mut s = state.lock().unwrap();
            s.data_dir = Some(run_dir.clone());
            s.stopping = false;
            s.error.clear();
        }

        lifecycle.startup = Some(std::thread::spawn(move || {
            let opts = EmbeddedOptions {
                config_path,
                data_dir: Some(run_dir),
                web_dir: None,
                mode: MODE_DESKTOP.to_string(),
                repair_db: false,
                biometric_hmac_key: Some(hmac_key),
                native_lib_dir: None,
                extra_core_search_dirs: extra_dirs,
                emit_stdout_ipc: false,
                desktop_executable,
                ..Default::default()
            };
            match desktop_runtime().block_on(start_embedded(opts)) {
                Ok(StartOutcome::Running(handle)) => {
                    let conn = serde_json::json!({
                        "url": handle.url,
                        "token": handle.token,
                        "mode": handle.mode,
                    });
                    if let Ok(mut s) = state.lock() {
                        if !s.stopping {
                            s.connection = Some(conn);
                            s.error.clear();
                        }
                        // Even if exit raced startup, stop_desktop joins this
                        // thread and owns teardown of the newly created handle.
                        s.handle = Some(handle);
                    }
                }
                Ok(StartOutcome::AlreadyRunning) => {
                    if let Ok(mut s) = state.lock() {
                        s.error = "另一个 PrismRay 后台实例正在运行".into();
                    }
                }
                Ok(StartOutcome::Repaired { .. }) => {}
                Err(err) => {
                    eprintln!("Desktop in-process core startup failed: {err}");
                    if let Ok(mut s) = state.lock() {
                        s.error = format!("后台启动失败: {err}");
                        s.connection = None;
                    }
                }
            }
        }));
        Ok(())
    }
}

pub fn stop(state: &State) {
    #[cfg(target_os = "android")]
    {
        if let Ok(mut s) = state.lock() {
            s.stopping = true;
            // On Android, keep the in-process core alive when Activity exits if VPN Service is active;
            // ProxyVpnService / system process lifecycle owns background core teardown.
        }
        return;
    }

    #[cfg(not(target_os = "android"))]
    stop_desktop(state, true);
}

#[cfg(not(target_os = "android"))]
fn stop_desktop(state: &State, exiting: bool) {
    let lifecycle = state.lock().unwrap().lifecycle.clone();
    let mut lifecycle = lifecycle.lock().unwrap();
    lifecycle.exiting |= exiting;
    {
        let mut s = state.lock().unwrap();
        s.stopping = true;
        s.connection = None;
    }
    if let Some(startup) = lifecycle.startup.take() {
        if startup.join().is_err() {
            eprintln!("Desktop backend startup thread failed during shutdown");
        }
    }
    let handle = state.lock().unwrap().handle.take();
    if let Some(h) = handle {
        // Each TPROXY operation, core and HTTP drain has its own deadline.
        // A shorter outer timeout would drop cleanup while it is in flight.
        desktop_runtime().block_on(h.shutdown());
    }
}

#[tauri::command]
pub async fn prepare_update(state: tauri::State<'_, State>) -> Result<(), String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let cloned = state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || stop_desktop(&cloned, false))
            .await
            .map_err(|e| format!("prepare_update failed: {}", e))?;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = state;
    Ok(())
}

#[tauri::command]
pub fn resume_backend(app: tauri::AppHandle, state: tauri::State<'_, State>) -> Result<(), String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        start(&app, state.inner().clone()).map_err(|e| e.to_string())?;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = (app, state);
    Ok(())
}
