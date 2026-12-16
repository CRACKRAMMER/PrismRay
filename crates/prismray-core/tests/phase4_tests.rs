// SPDX-License-Identifier: MPL-2.0

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tower::ServiceExt;

use prismray_core::api::ssrf::validate_fetch_target_url_with_options;
use prismray_core::api::ApiServer;
use prismray_core::appconfig::AppConfig;
use prismray_core::auth::{AuthManager, AuthOptions, MODE_DESKTOP, MODE_WEB};
use prismray_core::keyring::{KeyringOptions, KeyringStore};
use prismray_core::storage::Store;

fn setup_web_server(dir: &std::path::Path) -> (Arc<ApiServer>, Arc<AuthManager>) {
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".into();
    cfg.server.port = 18080;
    cfg.set_runtime_dir(dir.to_string_lossy().into_owned());
    let db_path = dir.join("prismray.db");
    cfg.storage.database_path = db_path.to_string_lossy().into_owned();
    cfg.storage.nodes_file = cfg.storage.database_path.clone();

    let store = Arc::new(Store::open(&db_path).expect("open store"));
    let auth = Arc::new(
        AuthManager::new(
            Arc::clone(&store),
            AuthOptions {
                mode: MODE_WEB.into(),
                keyring: None,
                bootstrap_override: "test-bootstrap-token".into(),
                runtime_singbox_config_path: None,
                appliance_key_path: Some(dir.join(".appliance.key")),
                low_memory: Some(true),
            },
        )
        .expect("init auth"),
    );
    let server = ApiServer::new(store, cfg);
    server.set_auth(Arc::clone(&auth));
    server.set_mode(MODE_WEB);
    server.set_settings_path(dir.join("settings.json").to_string_lossy().into_owned());
    (server, auth)
}

fn setup_desktop_server(dir: &std::path::Path) -> (Arc<ApiServer>, String) {
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".into();
    cfg.server.port = 18081;
    cfg.set_runtime_dir(dir.to_string_lossy().into_owned());
    let db_path = dir.join("prismray.db");
    cfg.storage.database_path = db_path.to_string_lossy().into_owned();
    cfg.storage.nodes_file = cfg.storage.database_path.clone();

    let store = Arc::new(Store::open(&db_path).expect("open store"));
    let kr = KeyringStore::new(KeyringOptions {
        service: "io.prismray.test".into(),
        account: "phase4-desktop-test".into(),
        fallback_path: Some(dir.join(".device.key")),
        disable_os_keyring: true,
    });
    let auth = Arc::new(
        AuthManager::new(
            Arc::clone(&store),
            AuthOptions {
                mode: MODE_DESKTOP.into(),
                keyring: Some(kr),
                bootstrap_override: String::new(),
                runtime_singbox_config_path: None,
                appliance_key_path: None,
                low_memory: Some(true),
            },
        )
        .expect("init desktop auth"),
    );
    let server = ApiServer::new(store, cfg);
    server.set_auth(auth);
    server.set_mode(MODE_DESKTOP);
    let token = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567".to_string();
    server.set_desktop_token(&token);
    server.set_settings_path(dir.join("settings.json").to_string_lossy().into_owned());
    (server, token)
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("parse json")
}

#[tokio::test]
async fn web_mode_cors_csrf_auth_and_lock_gates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (server, _auth) = setup_web_server(tmp.path());
    let app = server.router();

    // 1. Disallowed origin -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/auth/status")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Uninitialized protected route -> 428 Precondition Required
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/nodes")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED);

    // 3. Browser Origin mutating request without X-PrismRay-CSRF -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/initialize")
                .header(header::ORIGIN, "http://127.0.0.1:18080")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"password":"strong-pass-123","bootstrap_token":"test-bootstrap-token"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Initialize with X-PrismRay-CSRF: 1 -> 200 + Set-Cookie prismray_session
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/initialize")
                .header(header::ORIGIN, "http://127.0.0.1:18080")
                .header("X-PrismRay-CSRF", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"password":"strong-pass-123","bootstrap_token":"test-bootstrap-token"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    assert!(cookie_pair.starts_with("prismray_session="));

    // 5. Protected route without cookie -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/nodes")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 6. Protected route with cookie -> 200
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/nodes")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 7. Lock vault -> protected route returns 423 Locked
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/lock")
                .header(header::COOKIE, &cookie_pair)
                .header("X-PrismRay-CSRF", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/nodes")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::LOCKED);
}

#[tokio::test]
async fn desktop_crud_routing_profiles_and_encrypted_backup_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (server, token) = setup_desktop_server(tmp.path());
    let app = server.router();
    let auth_hdr = format!("Bearer {token}");

    // Add structured node
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/nodes")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "Phase4Node",
                        "protocol": "vless",
                        "address": "203.0.113.10",
                        "port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                        "security": "tls",
                        "sni": "example.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let node = body_json(resp).await;
    let node_id = node["id"].as_str().unwrap().to_string();
    assert_eq!(node["name"].as_str().unwrap(), "Phase4Node");

    // Export node URI
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/nodes/{node_id}/uri"))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let uri_val = body_json(resp).await;
    assert!(uri_val["uri"].as_str().unwrap().starts_with("vless://"));

    // Create group containing node
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/groups")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"name":"EdgeGroup","strategy":"urltest","node_ids":[node_id]})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let grp = body_json(resp).await;
    assert_eq!(grp["name"].as_str().unwrap(), "EdgeGroup");

    // Routing simulate
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/routing/simulate")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"ip":"192.168.1.1"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sim = body_json(resp).await;
    assert_eq!(sim["action"].as_str().unwrap(), "route");
    assert_eq!(sim["outbound"].as_str().unwrap(), "direct");

    // Encrypted backup export (v5 Argon2id + AES-256-GCM)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/backup/export")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"passphrase":"backup-secret-passphrase"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let enc_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let enc_json: Value = serde_json::from_slice(&enc_bytes).unwrap();
    assert_eq!(enc_json["version"].as_i64(), Some(5));
    assert_eq!(
        enc_json["format"].as_str(),
        Some("prismray-encrypted-backup")
    );

    // Wrong passphrase -> 400
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/backup")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("X-Backup-Passphrase", "wrong-passphrase")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(enc_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Correct passphrase restore -> 200 & node preserved
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/backup?mode=merge")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("X-Backup-Passphrase", "backup-secret-passphrase")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(enc_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let merged = body_json(resp).await;
    assert_eq!(merged["mode"].as_str(), Some("merge"));
    assert_eq!(merged["nodes"].as_i64(), Some(1));
}

#[tokio::test]
async fn ssrf_policy_blocks_imds_loopback_and_private_targets() {
    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/api/auth/status",
        "http://[::1]:8080/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://192.168.8.1/sub.txt",
        "http://10.0.0.1/sub.txt",
        "http://router.lan/sub.txt",
        "http://node.tail1234.ts.net/sub.txt",
    ] {
        let res = validate_fetch_target_url_with_options(blocked, false, true).await;
        assert!(res.is_err(), "expected SSRF block for {blocked}");
    }

    // With allow_private_lan = true, RFC1918 is permitted while IMDS & loopback stay blocked
    assert!(
        validate_fetch_target_url_with_options("http://192.168.8.1/sub.txt", true, true)
            .await
            .is_ok()
    );
    assert!(
        validate_fetch_target_url_with_options("http://169.254.169.254/latest/", true, true)
            .await
            .is_err()
    );
    assert!(
        validate_fetch_target_url_with_options("http://127.0.0.1:8080/", true, true)
            .await
            .is_err()
    );
    assert!(
        validate_fetch_target_url_with_options("http://metadata.google.internal/", true, true)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn websocket_logs_closes_with_4401_on_session_revocation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (server, _auth) = setup_web_server(tmp.path());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let mut g = server.config_snapshot().unwrap();
        g.server.port = addr.port();
    }
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let app = server
        .router()
        .into_make_service_with_connect_info::<SocketAddr>();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Initialize web session
    let resp = client
        .post(format!("{base}/api/auth/initialize"))
        .header("X-PrismRay-CSRF", "1")
        .json(&json!({
            "password": "ws-test-password-123",
            "bootstrap_token": "test-bootstrap-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie_val = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Open WebSocket to /api/logs with session cookie
    let mut ws_req = format!("ws://{addr}/api/logs")
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert(header::COOKIE, cookie_val.parse().unwrap());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("connect ws /api/logs");

    // Revoke session via /api/auth/lock-session -> WS must receive Close(4401)
    let lock_resp = client
        .post(format!("{base}/api/auth/lock-session"))
        .header(header::COOKIE, &cookie_val)
        .header("X-PrismRay-CSRF", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status(), StatusCode::NO_CONTENT);

    let close_code = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(msg) = ws_stream.next().await {
            if let Ok(WsMsg::Close(Some(frame))) = msg {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .expect("wait ws close");
    assert_eq!(close_code, Some(4401));

    let _ = shutdown_tx.send(());
    let _ = srv_handle.await;
}
