// SPDX-License-Identifier: MPL-2.0
#![cfg(target_os = "android")]

use std::path::PathBuf;
use std::sync::{Mutex, Once, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use prismray_core::auth::MODE_ANDROID;
use prismray_core::embedded::{start_embedded, EmbeddedHandle, EmbeddedOptions, StartOutcome};

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static HANDLE: OnceLock<Mutex<Option<EmbeddedHandle>>> = OnceLock::new();
static START_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static ANDROID_TZ: OnceLock<Mutex<Option<(Option<String>, Option<i32>)>>> = OnceLock::new();
static LOG_INIT: Once = Once::new();

pub fn cached_android_timezone() -> Option<(Option<String>, Option<i32>)> {
    ANDROID_TZ
        .get()
        .and_then(|m| m.lock().ok().and_then(|g| g.clone()))
}

fn cache_android_timezone(tz_name: Option<String>, tz_offset_sec: Option<i32>) {
    if tz_name.is_none() && tz_offset_sec.is_none() {
        return;
    }
    let slot = ANDROID_TZ.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some((tz_name, tz_offset_sec));
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("create Android Tokio runtime")
    })
}

fn handle_slot() -> &'static Mutex<Option<EmbeddedHandle>> {
    HANDLE.get_or_init(|| Mutex::new(None))
}

fn start_lock() -> &'static Mutex<()> {
    START_LOCK.get_or_init(|| Mutex::new(()))
}

fn init_logging_once() {
    LOG_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    });
}

pub fn ensure_android_core(
    data_dir: PathBuf,
    cache_dir: Option<PathBuf>,
    native_lib_dir: Option<PathBuf>,
    tz_name: Option<String>,
    tz_offset_sec: Option<i32>,
) -> Result<serde_json::Value, String> {
    init_logging_once();

    // Fast path: already running in-process.
    if let Ok(guard) = handle_slot().lock() {
        if let Some(ref h) = *guard {
            return Ok(serde_json::json!({
                "url": h.url,
                "token": h.token,
                "mode": h.mode,
            }));
        }
    }

    let _start_guard = start_lock().lock().map_err(|e| e.to_string())?;

    // Re-check after acquiring startup lock.
    if let Ok(guard) = handle_slot().lock() {
        if let Some(ref h) = *guard {
            return Ok(serde_json::json!({
                "url": h.url,
                "token": h.token,
                "mode": h.mode,
            }));
        }
    }

    std::fs::create_dir_all(&data_dir).map_err(|e| format!("create data_dir: {e}"))?;
    if let Some(ref tmp) = cache_dir {
        let _ = std::fs::create_dir_all(tmp);
    }

    let opts = EmbeddedOptions {
        config_path: data_dir.join("settings.json"),
        data_dir: Some(data_dir),
        web_dir: None,
        mode: MODE_ANDROID.to_string(),
        repair_db: false,
        biometric_hmac_key: None,
        native_lib_dir,
        extra_core_search_dirs: Vec::new(),
        emit_stdout_ipc: false,
        cache_dir,
        tz_name,
        tz_offset_sec,
        ..Default::default()
    };

    let outcome = runtime().block_on(start_embedded(opts))?;
    match outcome {
        StartOutcome::Running(h) => {
            let conn = serde_json::json!({
                "url": h.url,
                "token": h.token,
                "mode": h.mode,
            });
            *handle_slot().lock().map_err(|e| e.to_string())? = Some(h);
            Ok(conn)
        }
        StartOutcome::AlreadyRunning => {
            Err("another Android core instance holds backend.lock".to_string())
        }
        StartOutcome::Repaired { .. } => Err("unexpected repair outcome".to_string()),
    }
}

pub fn stop_android_core() {
    // Do not let a replacement core start against the same store and sockets
    // until the previous handle has finished its per-resource shutdown.
    let _guard = start_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = handle_slot().lock().ok().and_then(|mut g| g.take());
    if let Some(h) = prev {
        runtime().block_on(h.shutdown());
    }
}

pub fn is_android_core_running() -> bool {
    handle_slot().lock().map(|g| g.is_some()).unwrap_or(false)
}

pub fn android_core_ipc_json() -> Option<String> {
    handle_slot()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|h| h.ipc_json()))
}

fn read_jstring(env: &mut JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    match env.get_string(&s) {
        Ok(v) => v.to_string_lossy().into_owned(),
        Err(_) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            String::new()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_crackrammer_prismray_PrismRayCoreNative_startCore(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    cache_dir: JString,
    native_lib_dir: JString,
    tz_name: JString,
    tz_offset_sec: jint,
) -> jstring {
    let data_str = read_jstring(&mut env, data_dir);
    let cache_str = read_jstring(&mut env, cache_dir);
    let native_str = read_jstring(&mut env, native_lib_dir);
    let tz_str = read_jstring(&mut env, tz_name);

    let data_path = PathBuf::from(data_str.trim());
    let cache_opt = (!cache_str.trim().is_empty()).then(|| PathBuf::from(cache_str.trim()));
    let native_opt = (!native_str.trim().is_empty()).then(|| PathBuf::from(native_str.trim()));
    let tz_opt = (!tz_str.trim().is_empty()).then_some(tz_str);
    cache_android_timezone(tz_opt.clone(), Some(tz_offset_sec));

    let out_str = match ensure_android_core(
        data_path,
        cache_opt,
        native_opt,
        tz_opt,
        Some(tz_offset_sec),
    ) {
        Ok(val) => val.to_string(),
        Err(err) => {
            eprintln!("PrismRayCoreNative.startCore failed: {err}");
            serde_json::json!({ "error": err }).to_string()
        }
    };

    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    env.new_string(out_str)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_crackrammer_prismray_PrismRayCoreNative_stopCore(
    _env: JNIEnv,
    _class: JClass,
) {
    stop_android_core();
}

#[no_mangle]
pub extern "system" fn Java_com_crackrammer_prismray_PrismRayCoreNative_isRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if is_android_core_running() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_crackrammer_prismray_PrismRayCoreNative_getIpcJson(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = android_core_ipc_json().unwrap_or_default();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
