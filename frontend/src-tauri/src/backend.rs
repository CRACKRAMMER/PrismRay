// SPDX-License-Identifier: MPL-2.0
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, Once},
};
#[cfg(not(target_os = "android"))]
use std::{sync::OnceLock, time::Duration};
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

pub struct Backend {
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

pub fn biometric_hmac_key_bytes(state: &State) -> [u8; 32] {
    state
        .lock()
        .map(|s| s.biometric_hmac_key)
        .unwrap_or([0u8; 32])
}

#[tauri::command]
pub fn backend_connection(state: tauri::State<'_, State>) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "android")]
    {
        if let Some(raw) = crate::android_jni::android_core_ipc_json() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Ok(mut s) = state.lock() {
                    s.connection = Some(val.clone());
                    s.error.clear();
                }
                return Ok(val);
            }
        }
    }
    let s = state.lock().map_err(|e| e.to_string())?;
    s.connection.clone().ok_or_else(|| {
        if s.error.is_empty() {
            "后台正在启动".into()
        } else {
            s.error.clone()
        }
    })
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
            let (tz_name, tz_offset) = detect_android_timezone();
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
        let cfg_dir = app.path().config_dir()?.join("prismray");
        let run_dir = app.path().local_data_dir()?.join("prismray");
        std::fs::create_dir_all(&cfg_dir)?;
        std::fs::create_dir_all(&run_dir)?;
        let config_path = cfg_dir.join("settings.json");
        let extra_dirs = desktop_core_search_dirs(app);
        let hmac_key = biometric_hmac_key_bytes(&state).to_vec();

        if let Ok(appimage) = std::env::var("APPIMAGE") {
            if !appimage.trim().is_empty() {
                std::env::set_var("PRISMRAY_DESKTOP_EXECUTABLE", appimage);
            }
        } else if let Ok(current_exe) = std::env::current_exe() {
            std::env::set_var("PRISMRAY_DESKTOP_EXECUTABLE", current_exe);
        }

        {
            let mut s = state.lock().unwrap();
            s.data_dir = Some(run_dir.clone());
            s.stopping = false;
        }

        std::thread::spawn(move || {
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
            };
            match desktop_runtime().block_on(start_embedded(opts)) {
                Ok(StartOutcome::Running(handle)) => {
                    let conn = serde_json::json!({
                        "url": handle.url,
                        "token": handle.token,
                        "mode": handle.mode,
                    });
                    let mut should_shutdown = None;
                    if let Ok(mut s) = state.lock() {
                        if s.stopping {
                            should_shutdown = Some(handle);
                        } else {
                            s.connection = Some(conn);
                            s.handle = Some(handle);
                            s.error.clear();
                        }
                    }
                    if let Some(h) = should_shutdown {
                        let _ = desktop_runtime().block_on(async move {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(8), h.shutdown()).await;
                        });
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
        });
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
    {
        let handle = {
            let mut s = state.lock().unwrap();
            s.stopping = true;
            s.connection = None;
            s.handle.take()
        };
        if let Some(h) = handle {
            let _ = desktop_runtime().block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(10), h.shutdown()).await;
            });
        }
    }
}

#[tauri::command]
pub async fn prepare_update(state: tauri::State<'_, State>) -> Result<(), String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let cloned = state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || stop(&cloned))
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
        let needs_start = {
            let mut s = state.lock().map_err(|e| e.to_string())?;
            s.stopping = false;
            s.handle.is_none()
        };
        if needs_start {
            start(&app, state.inner().clone()).map_err(|e| e.to_string())?;
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = (app, state);
    Ok(())
}
