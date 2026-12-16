// SPDX-License-Identifier: MPL-2.0

use std::path::{Component, Path, PathBuf};

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;

use crate::singbox::system_mesh::probe_host_interfaces;

pub fn append_unique_origin(origins: &mut Vec<String>, origin: String) {
    if !origins.iter().any(|existing| existing == &origin) {
        origins.push(origin);
    }
}

pub fn format_http_origin(host: &str, port: i32) -> String {
    let mut h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if h.contains(':') {
        h = format!("[{h}]");
    }
    if port == 80 {
        format!("http://{h}")
    } else {
        format!("http://{h}:{port}")
    }
}

pub fn compute_runtime_origins(bind_host_raw: &str, port: i32) -> Vec<String> {
    let mut origins = Vec::new();
    for host in ["127.0.0.1", "localhost", "::1"] {
        append_unique_origin(&mut origins, format_http_origin(host, port));
    }
    let bind_host = bind_host_raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if !bind_host.is_empty()
        && bind_host != "127.0.0.1"
        && bind_host != "localhost"
        && bind_host != "::1"
    {
        if bind_host == "0.0.0.0" || bind_host == "::" {
            for iface in probe_host_interfaces() {
                for &ip in &iface.addrs {
                    if ip.is_loopback() {
                        continue;
                    }
                    match ip {
                        std::net::IpAddr::V4(v4) => {
                            if !v4.is_link_local() {
                                append_unique_origin(
                                    &mut origins,
                                    format_http_origin(&v4.to_string(), port),
                                );
                            }
                        }
                        std::net::IpAddr::V6(v6) => {
                            if bind_host == "::" && (v6.segments()[0] & 0xffc0) != 0xfe80 {
                                append_unique_origin(
                                    &mut origins,
                                    format_http_origin(&v6.to_string(), port),
                                );
                            }
                        }
                    }
                }
            }
        } else {
            append_unique_origin(&mut origins, format_http_origin(bind_host, port));
        }
    }
    origins
}

pub fn validate_web_dir(dir: &Path) -> Result<PathBuf, String> {
    let canonical_root =
        std::fs::canonicalize(dir).map_err(|e| format!("open web dir {}: {e}", dir.display()))?;
    let index_path = canonical_root.join("index.html");
    let meta = std::fs::metadata(&index_path)
        .map_err(|_| "web directory must contain a built index.html".to_string())?;
    if meta.is_dir() {
        return Err("web directory must contain a built index.html".into());
    }
    let canonical_index = std::fs::canonicalize(&index_path)
        .map_err(|_| "web directory must contain a built index.html".to_string())?;
    if !canonical_index.starts_with(&canonical_root) {
        return Err("index.html escapes web directory".into());
    }
    Ok(canonical_root)
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("wasm") => "application/wasm",
        Some("txt") | Some("map") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Serves strictly allowed compiled frontend assets confined inside `web_root`
/// (blocking symlinks escaping root, dotfiles, directory listings, and private files).
pub async fn serve_web_asset(web_root: &Path, req_path: &str) -> Response {
    if req_path != "/"
        && req_path != "/index.html"
        && req_path != "/vite.svg"
        && req_path != "/favicon.svg"
        && (!req_path.starts_with("/assets/") || req_path.ends_with('/'))
    {
        return not_found_response();
    }
    for part in req_path.split('/') {
        if part.starts_with('.') {
            return not_found_response();
        }
    }
    let rel_str = if req_path == "/" {
        "index.html"
    } else {
        req_path.trim_start_matches('/')
    };
    let rel = Path::new(rel_str);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return not_found_response(),
        }
    }
    let candidate = web_root.join(rel);
    let canonical = match std::fs::canonicalize(&candidate) {
        Ok(p) => p,
        Err(_) => return not_found_response(),
    };
    if !canonical.starts_with(web_root) {
        return not_found_response();
    }
    let meta = match tokio::fs::metadata(&canonical).await {
        Ok(m) if !m.is_dir() => m,
        _ => return not_found_response(),
    };
    let _ = meta;
    let bytes = match tokio::fs::read(&canonical).await {
        Ok(b) => b,
        Err(_) => return not_found_response(),
    };
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type_for_path(&canonical)),
    );
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

fn not_found_response() -> Response {
    let mut resp = Response::new(Body::from("404 page not found\n"));
    *resp.status_mut() = StatusCode::NOT_FOUND;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
