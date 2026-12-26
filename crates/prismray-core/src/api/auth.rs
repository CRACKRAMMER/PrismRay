// SPDX-License-Identifier: MPL-2.0

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::auth::{SessionPolicy, MODE_ANDROID, MODE_DESKTOP, MODE_WEB};
use crate::version::APP_VERSION;

use super::{ApiError, ApiServer, SECURITY_ALLOW_LAN_FETCH_SETTING_KEY};

pub const SESSION_COOKIE_NAME: &str = "prismray_session";

pub fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        let raw = match val.to_str() {
            Ok(s) => s,
            Err(_) => continue,
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, secure: bool, clear: bool) -> HeaderValue {
    let mut s = if clear {
        format!(
            "{SESSION_COOKIE_NAME}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME}={token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=43200"
        )
    };
    if secure {
        s.push_str("; Secure");
    }
    HeaderValue::from_str(&s).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "prismray_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0",
        )
    })
}

pub fn is_https_headers(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn is_background_polling_route(method: &Method, path: &str) -> bool {
    if *method != Method::GET {
        return false;
    }
    matches!(
        path,
        "/api/process/status"
            | "/api/traffic"
            | "/api/traffic/history"
            | "/api/logs"
            | "/api/connections"
            | "/api/tailscale"
            | "/api/tailscale/taildrop/inbox"
            | "/api/tun"
            | "/api/tun/privilege"
            | "/api/system-proxy"
            | "/api/auth/status"
            | "/api/router/tproxy"
            | "/api/vpn/android/status"
            | "/api/vpn/android/telemetry"
            | "/api/vpn/android/tailscale/status"
    )
}

pub fn query_param_value(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if k == key {
            return Some(v.into_owned());
        }
    }
    None
}

impl ApiServer {
    pub fn desktop_trusted_headers(&self, headers: &HeaderMap) -> bool {
        let expected = self.desktop_token();
        if expected.is_empty() {
            return false;
        }
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let want = format!("Bearer {expected}");
        got.len() == want.len() && bool::from(got.as_bytes().ct_eq(want.as_bytes()))
    }

    pub fn desktop_trusted_request(
        &self,
        headers: &HeaderMap,
        path: &str,
        query: Option<&str>,
    ) -> bool {
        let expected = self.desktop_token();
        if expected.is_empty() {
            return false;
        }
        let mut got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if got.is_empty() && matches!(path, "/api/logs" | "/api/traffic" | "/api/connections") {
            if let Some(tok) = query_param_value(query, "token") {
                got = format!("Bearer {tok}");
            }
        }
        let want = format!("Bearer {expected}");
        got.len() == want.len() && bool::from(got.as_bytes().ct_eq(want.as_bytes()))
    }

    pub fn request_authenticated_with_activity(
        &self,
        headers: &HeaderMap,
        path: &str,
        query: Option<&str>,
        count_activity: bool,
    ) -> bool {
        if self.desktop_trusted_request(headers, path, query) {
            if let Some(auth) = self.auth() {
                if auth.ui_locked() {
                    return false;
                }
                if count_activity {
                    let _ = auth.touch_activity("", true);
                }
            }
            return true;
        }
        let Some(auth) = self.auth() else {
            return true;
        };
        let Some(cookie) = extract_cookie(headers, SESSION_COOKIE_NAME) else {
            return false;
        };
        auth.valid_with_activity(cookie, count_activity)
    }

    pub fn ws_auth_active(&self, headers: &HeaderMap, path: &str, query: Option<&str>) -> bool {
        let Some(auth) = self.auth() else {
            return self.desktop_token().is_empty()
                || self.desktop_trusted_request(headers, path, query);
        };
        let (initialized, unlocked) = auth.status();
        if !initialized || !unlocked || auth.ui_locked() {
            return false;
        }
        self.request_authenticated_with_activity(headers, path, query, false)
    }

    pub fn effective_proxy_running(&self) -> bool {
        if !self.ensure_orchestrator().status().running {
            return false;
        }
        if self.is_android_power_mode() {
            return self.ensure_android_vpn().status().active;
        }
        true
    }

    pub fn effective_tailscale_running(&self) -> bool {
        if !self.effective_proxy_running() {
            return false;
        }
        let Ok(cfg) = self.tailscale_config(false) else {
            return false;
        };
        if !cfg.enabled {
            return false;
        }
        let st = self.tailscale_runtime_status(&cfg, self.tailscale_state_exists());
        st.state == "connected" || st.state == "connecting"
    }

    fn verify_desktop_biometric_proof(&self, challenge: &str, signature_hex: &str) -> bool {
        let challenge = challenge.trim();
        let signature_hex = signature_hex.trim();
        if challenge.is_empty() || signature_hex.is_empty() {
            return false;
        }
        let (key, exp_opt) = {
            let mut bio = self.bio_mu.lock().unwrap();
            let key = bio.hmac_key.clone();
            let exp = bio.challenges.remove(challenge);
            (key, exp)
        };
        if key.len() < 32 {
            return false;
        }
        let Some(exp) = exp_opt else {
            return false;
        };
        if Instant::now() > exp {
            return false;
        }
        let Ok(sig_bytes) = hex::decode(signature_hex) else {
            return false;
        };
        type HmacSha256 = Hmac<Sha256>;
        let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
            return false;
        };
        mac.update(challenge.as_bytes());
        mac.verify_slice(&sig_bytes).is_ok()
    }
}

pub struct MaybeConnectInfo(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeConnectInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| *addr),
        ))
    }
}

fn client_ip_str(connect_info: MaybeConnectInfo) -> String {
    connect_info
        .0
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default()
}

pub async fn handle_auth_status(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let mut mode = s.mode();
    if mode.is_empty() {
        if let Some(auth) = s.auth() {
            mode = auth.mode().to_string();
        } else if s.is_desktop_mode() {
            mode = MODE_DESKTOP.to_string();
        } else {
            mode = MODE_WEB.to_string();
        }
    }
    let Some(auth) = s.auth() else {
        let pol = SessionPolicy::default();
        return Ok(Json(json!({
            "mode": mode,
            "app_version": APP_VERSION,
            "initialized": true,
            "unlocked": true,
            "ui_locked": false,
            "authentication": false,
            "authenticated": true,
            "password_lock_enabled": false,
            "biometric_enabled": false,
            "proxy_running": s.effective_proxy_running(),
            "tailscale_running": s.effective_tailscale_running(),
            "idle_lock_minutes": pol.idle_lock_minutes,
            "auto_start_proxy_when_locked": pol.auto_start_proxy_when_locked,
            "biometric_auto_prompt": pol.biometric_auto_prompt,
            "appliance_supported": false,
            "appliance_autounlock_enabled": false,
        })));
    };
    let (initialized, unlocked) = auth.status();
    let ui_locked = auth.ui_locked();
    let authenticated = initialized
        && s.request_authenticated_with_activity(&headers, "/api/auth/status", None, false);
    let password_locked = auth.password_locked();
    let biometric_enabled = auth.biometric_enabled();
    let pol = auth.session_policy();
    let is_local_ipc = s.desktop_trusted_headers(&headers);

    let mut payload = serde_json::Map::new();
    payload.insert("mode".into(), json!(mode));
    payload.insert("initialized".into(), json!(initialized));
    payload.insert(
        "unlocked".into(),
        json!(unlocked && authenticated && !ui_locked),
    );
    payload.insert("ui_locked".into(), json!(ui_locked));
    payload.insert("authentication".into(), json!(true));
    payload.insert("authenticated".into(), json!(authenticated));
    payload.insert("password_lock_enabled".into(), json!(password_locked));
    payload.insert(
        "bootstrap_token_required".into(),
        json!(!s.is_desktop_mode() && !initialized),
    );
    payload.insert(
        "auto_start_proxy_when_locked".into(),
        json!(pol.auto_start_proxy_when_locked),
    );
    if is_local_ipc || authenticated {
        payload.insert("proxy_running".into(), json!(s.effective_proxy_running()));
        payload.insert(
            "tailscale_running".into(),
            json!(s.effective_tailscale_running()),
        );
        payload.insert("biometric_enabled".into(), json!(biometric_enabled));
        payload.insert(
            "biometric_auto_prompt".into(),
            json!(pol.biometric_auto_prompt),
        );
    }
    if authenticated {
        payload.insert("app_version".into(), json!(APP_VERSION));
        payload.insert("vault_unlocked".into(), json!(unlocked));
        payload.insert("idle_lock_minutes".into(), json!(pol.idle_lock_minutes));
        payload.insert(
            "appliance_supported".into(),
            json!(auth.appliance_supported()),
        );
        payload.insert(
            "appliance_autounlock_enabled".into(),
            json!(auth.appliance_auto_unlock_enabled()),
        );
    }
    Ok(Json(Value::Object(payload)))
}

#[derive(Deserialize)]
pub struct AuthInitializeReq {
    #[serde(default)]
    password: String,
    #[serde(default)]
    bootstrap_token: String,
}

pub async fn handle_auth_initialize(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    headers: HeaderMap,
    Json(req): Json<AuthInitializeReq>,
) -> Result<Response, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    };
    let trusted = s.desktop_trusted_headers(&headers);
    let ip = client_ip_str(connect_info);
    let auth_clone = auth.clone();
    let pw = Zeroizing::new(req.password);
    let boot = req.bootstrap_token.trim().to_string();
    let token = tokio::task::spawn_blocking(move || -> Result<String, (StatusCode, String)> {
        auth_clone
            .initialize_with_ip(&pw, &boot, trusted, &ip)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        auth_clone
            .issue_session()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|(code, msg)| ApiError::new(code, msg))?;

    s.maybe_seed_common_rules();
    let mut resp = Json(json!({"initialized": true, "unlocked": true})).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&token, is_https_headers(&headers), false),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub struct AuthLoginReq {
    #[serde(default)]
    password: String,
}

pub async fn handle_auth_login(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    headers: HeaderMap,
    Json(req): Json<AuthLoginReq>,
) -> Result<Response, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    };
    let ip = client_ip_str(connect_info);
    let auth_clone = auth.clone();
    let pw = Zeroizing::new(req.password);
    let token = tokio::task::spawn_blocking(move || auth_clone.login(&pw, &ip))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(|e| ApiError::new(StatusCode::UNAUTHORIZED, e))?;

    s.maybe_seed_common_rules();
    let s_bg = s.clone();
    tokio::spawn(async move {
        s_bg.restore_last_session().await;
    });
    let mut resp = Json(json!({"unlocked": true})).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&token, is_https_headers(&headers), false),
    );
    Ok(resp)
}

pub async fn handle_auth_logout(State(s): State<Arc<ApiServer>>, headers: HeaderMap) -> Response {
    if let Some(auth) = s.auth() {
        if let Some(cookie) = extract_cookie(&headers, SESSION_COOKIE_NAME) {
            auth.logout(cookie);
        }
        if s.desktop_trusted_headers(&headers) && auth.password_locked() {
            let _ = auth.lock_session();
        }
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie("", is_https_headers(&headers), true),
    );
    resp
}

pub async fn handle_auth_lock(State(s): State<Arc<ApiServer>>) -> Result<StatusCode, ApiError> {
    if let Some(auth) = s.auth() {
        auth.try_lock()
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_auth_lock_session(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(auth) = s.auth() {
        auth.lock_session()
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie("", is_https_headers(&headers), true),
    );
    Ok(resp)
}

pub async fn handle_auth_activity(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let Some(auth) = s.auth() else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let tok = extract_cookie(&headers, SESSION_COOKIE_NAME).unwrap_or("");
    if !auth.touch_activity(tok, s.desktop_trusted_headers(&headers)) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "session expired"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_get_session_policy(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    let Some(auth) = s.auth() else {
        let pol = SessionPolicy::default();
        return Ok(Json(serde_json::to_value(pol).unwrap_or_default()));
    };
    let pol = auth.session_policy();
    Ok(Json(json!({
        "idle_lock_minutes": pol.idle_lock_minutes,
        "auto_start_proxy_when_locked": pol.auto_start_proxy_when_locked,
        "biometric_auto_prompt": pol.biometric_auto_prompt,
        "appliance_supported": auth.appliance_supported(),
        "appliance_autounlock_enabled": auth.appliance_auto_unlock_enabled(),
    })))
}

#[derive(Deserialize)]
pub struct SessionPolicyPutReq {
    idle_lock_minutes: Option<i32>,
    auto_start_proxy_when_locked: Option<bool>,
    biometric_auto_prompt: Option<bool>,
    #[serde(default)]
    current_password: String,
}

pub async fn handle_put_session_policy(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    Json(req): Json<SessionPolicyPutReq>,
) -> Result<Json<Value>, ApiError> {
    let Some(auth) = s.auth() else {
        let pol = SessionPolicy::default();
        return Ok(Json(serde_json::to_value(pol).unwrap_or_default()));
    };
    let mut pol = auth.session_policy();
    if let Some(v) = req.idle_lock_minutes {
        if !matches!(v, 0 | 5 | 15 | 30 | 60) {
            return Err(ApiError::bad_request(
                "空闲自动上锁时长仅支持：关闭(0)、5、15、30 或 60 分钟",
            ));
        }
        if v > 0 && !auth.password_locked() {
            return Err(ApiError::bad_request(
                "请先启用启动密码锁，再配置空闲自动上锁",
            ));
        }
        pol.idle_lock_minutes = v;
    }
    if let Some(v) = req.biometric_auto_prompt {
        pol.biometric_auto_prompt = v;
    }
    if let Some(want_auto) = req.auto_start_proxy_when_locked {
        if auth.appliance_supported() && want_auto != auth.appliance_auto_unlock_enabled() {
            let auth_clone = auth.clone();
            let pw = Zeroizing::new(req.current_password);
            let ip = client_ip_str(connect_info);
            tokio::task::spawn_blocking(move || {
                auth_clone.set_appliance_auto_unlock(want_auto, &pw, &ip)
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(ApiError::bad_request)?;
        }
        pol.auto_start_proxy_when_locked = want_auto;
    }
    let auth_save = auth.clone();
    tokio::task::spawn_blocking(move || auth_save.set_session_policy(pol))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?;
    let updated = auth.session_policy();
    Ok(Json(json!({
        "idle_lock_minutes": updated.idle_lock_minutes,
        "auto_start_proxy_when_locked": updated.auto_start_proxy_when_locked,
        "biometric_auto_prompt": updated.biometric_auto_prompt,
        "appliance_supported": auth.appliance_supported(),
        "appliance_autounlock_enabled": auth.appliance_auto_unlock_enabled(),
    })))
}

#[derive(Deserialize)]
pub struct ApplianceAutoUnlockReq {
    enabled: bool,
    #[serde(default)]
    current_password: String,
}

pub async fn handle_appliance_auto_unlock(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    Json(req): Json<ApplianceAutoUnlockReq>,
) -> Result<Json<Value>, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::bad_request(
            "当前模式不支持路由器无人值守开机自启",
        ));
    };
    if !auth.appliance_supported() {
        return Err(ApiError::bad_request(
            "当前模式不支持路由器无人值守开机自启",
        ));
    }
    let ip = client_ip_str(connect_info);
    let auth_clone = auth.clone();
    let pw = Zeroizing::new(req.current_password);
    tokio::task::spawn_blocking(move || {
        auth_clone.set_appliance_auto_unlock(req.enabled, &pw, &ip)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;
    Ok(Json(json!({
        "appliance_autounlock_enabled": auth.appliance_auto_unlock_enabled(),
        "auto_start_proxy_when_locked": auth.session_policy().auto_start_proxy_when_locked,
    })))
}

#[derive(Deserialize)]
pub struct PasswordLockReq {
    enabled: bool,
    #[serde(default)]
    password: String,
    #[serde(default)]
    current_password: String,
}

pub async fn handle_password_lock(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    headers: HeaderMap,
    Json(req): Json<PasswordLockReq>,
) -> Result<Response, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    };
    let ip = client_ip_str(connect_info);
    let auth_clone = auth.clone();
    let password = Zeroizing::new(req.password);
    let current_password = Zeroizing::new(req.current_password);
    let new_token = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
        if req.enabled {
            if auth_clone.password_locked() {
                auth_clone.change_password(&current_password, &password, &ip)?;
            } else {
                auth_clone.enable_password_lock(&password)?;
            }
            Ok(auth_clone.issue_session().ok().filter(|t| !t.is_empty()))
        } else {
            let pw: &str = if password.is_empty() {
                &current_password
            } else {
                &password
            };
            auth_clone.disable_password_lock(pw, &ip)?;
            Ok(None)
        }
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;

    let mut resp = Json(json!({
        "password_lock_enabled": auth.password_locked(),
        "biometric_enabled": auth.biometric_enabled(),
    }))
    .into_response();
    if let Some(tok) = new_token {
        resp.headers_mut().insert(
            header::SET_COOKIE,
            build_session_cookie(&tok, is_https_headers(&headers), false),
        );
    }
    Ok(resp)
}

#[derive(Deserialize)]
pub struct BiometricConfigReq {
    enabled: bool,
    #[serde(default)]
    current_password: String,
    #[serde(default)]
    hardware_wrap: bool,
}

pub async fn handle_biometric_config(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    headers: HeaderMap,
    Json(req): Json<BiometricConfigReq>,
) -> Result<Json<Value>, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    };
    if s.desktop_token().is_empty() || !s.desktop_trusted_headers(&headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "desktop trust required",
        ));
    }
    let use_hardware = req.hardware_wrap || auth.mode() == MODE_ANDROID || s.mode() == MODE_ANDROID;
    let ip = client_ip_str(connect_info);
    let auth_clone = auth.clone();
    let current_password = Zeroizing::new(req.current_password);
    if use_hardware {
        let kek_b64 = tokio::task::spawn_blocking(move || {
            auth_clone.set_biometric_unlock_hardware(req.enabled, &current_password, &ip)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::bad_request)?;
        let mut out = serde_json::Map::new();
        out.insert(
            "password_lock_enabled".into(),
            json!(auth.password_locked()),
        );
        out.insert("biometric_enabled".into(), json!(auth.biometric_enabled()));
        out.insert("hardware_wrap".into(), json!(true));
        if !kek_b64.is_empty() {
            out.insert("biometric_kek".into(), json!(kek_b64));
        }
        return Ok(Json(Value::Object(out)));
    }
    tokio::task::spawn_blocking(move || {
        auth_clone.set_biometric_unlock(req.enabled, &current_password, &ip)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;
    Ok(Json(json!({
        "password_lock_enabled": auth.password_locked(),
        "biometric_enabled": auth.biometric_enabled(),
    })))
}

pub async fn handle_biometric_challenge(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    if s.auth().is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    }
    if s.desktop_token().is_empty() || !s.desktop_trusted_headers(&headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "desktop trust required",
        ));
    }
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let nonce = URL_SAFE_NO_PAD.encode(raw);
    let now = Instant::now();
    {
        let mut bio = s.bio_mu.lock().unwrap();
        bio.challenges.retain(|_, exp| now <= *exp);
        if bio.challenges.len() >= 32 {
            bio.challenges.clear();
        }
        bio.challenges
            .insert(nonce.clone(), now + Duration::from_secs(60));
    }
    Ok(Json(json!({"challenge": nonce})))
}

#[derive(Deserialize, Default)]
pub struct BiometricUnlockReq {
    #[serde(default)]
    biometric_kek: String,
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    signature: String,
}

pub async fn handle_biometric_unlock(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let Some(auth) = s.auth() else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "authentication unavailable",
        ));
    };
    if s.desktop_token().is_empty() || !s.desktop_trusted_headers(&headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "desktop trust required",
        ));
    }
    let req: BiometricUnlockReq = if body.is_empty() {
        BiometricUnlockReq::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let token = if auth.mode() == MODE_ANDROID
        || s.mode() == MODE_ANDROID
        || !req.biometric_kek.trim().is_empty()
    {
        let kek = Zeroizing::new(req.biometric_kek.trim().to_string());
        if kek.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "hardware biometric key required",
            ));
        }
        let auth_clone = auth.clone();
        tokio::task::spawn_blocking(move || auth_clone.unlock_with_biometric_kek(&kek))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(|e| ApiError::new(StatusCode::UNAUTHORIZED, e))?
    } else {
        if !s.verify_desktop_biometric_proof(&req.challenge, &req.signature) {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "biometric challenge verification failed",
            ));
        }
        let auth_clone = auth.clone();
        tokio::task::spawn_blocking(move || auth_clone.unlock_with_biometric())
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(|e| ApiError::new(StatusCode::UNAUTHORIZED, e))?
    };

    s.maybe_seed_common_rules();
    let s_bg = s.clone();
    tokio::spawn(async move {
        s_bg.restore_last_session().await;
    });
    let mut resp = Json(json!({"unlocked": true})).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&token, is_https_headers(&headers), false),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub struct SudoCacheReq {
    #[serde(default)]
    password: String,
}

pub async fn handle_put_sudo_cache(
    State(s): State<Arc<ApiServer>>,
    connect_info: MaybeConnectInfo,
    Json(req): Json<SudoCacheReq>,
) -> Result<Json<Value>, ApiError> {
    let pw = Zeroizing::new(req.password);
    if pw.is_empty() {
        return Err(ApiError::bad_request("sudo password is required"));
    }
    let ip = client_ip_str(connect_info);
    if let Some(auth) = s.auth() {
        auth.check_ip_rate_limit(&ip)
            .map_err(|e| ApiError::new(StatusCode::TOO_MANY_REQUESTS, e))?;
    }
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let Some(sudo_bin) = crate::tun::find_admin_tool("sudo") else {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "未找到可信的系统 sudo 工具",
            ));
        };
        let mut pw_buf = Zeroizing::new(Vec::with_capacity(pw.len() + 1));
        pw_buf.extend_from_slice(pw.as_bytes());
        pw_buf.push(b'\n');
        let mut child = Command::new(&sudo_bin)
            .args(["-S", "-k", "-p", "", "-v"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "sudo 密码验证失败"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&pw_buf).await;
            let _ = stdin.shutdown().await;
        }
        let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
            .await
            .map_err(|_| {
                if let Some(auth) = s.auth() {
                    auth.record_ip_failure(&ip);
                }
                ApiError::new(StatusCode::UNAUTHORIZED, "sudo 密码验证超时")
            })?
            .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "sudo 密码验证失败"))?;
        if !status.success() {
            if let Some(auth) = s.auth() {
                auth.record_ip_failure(&ip);
            }
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "sudo 密码验证失败"));
        }
        if let Some(auth) = s.auth() {
            auth.clear_ip_rate_limit(&ip);
        }
    }
    s.store
        .put_secret("security.sudo_password", pw.as_bytes())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"cached": true})))
}

pub async fn handle_delete_sudo_cache(
    State(s): State<Arc<ApiServer>>,
) -> Result<StatusCode, ApiError> {
    s.store
        .delete_setting("security.sudo_password")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_get_security_policy(State(s): State<Arc<ApiServer>>) -> Json<Value> {
    Json(json!({
        "allow_lan_subscription_fetch": s.allow_lan_subscription_fetch(),
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SecurityPolicyPutReq {
    allow_lan_subscription_fetch: bool,
}

pub async fn handle_put_security_policy(
    State(s): State<Arc<ApiServer>>,
    Json(req): Json<SecurityPolicyPutReq>,
) -> Result<Json<Value>, ApiError> {
    s.store
        .put_setting(
            SECURITY_ALLOW_LAN_FETCH_SETTING_KEY,
            &req.allow_lan_subscription_fetch,
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.allow_lan_fetch.store(
        req.allow_lan_subscription_fetch,
        std::sync::atomic::Ordering::SeqCst,
    );
    Ok(Json(json!({
        "allow_lan_subscription_fetch": req.allow_lan_subscription_fetch,
    })))
}
