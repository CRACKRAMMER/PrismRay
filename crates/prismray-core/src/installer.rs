// SPDX-License-Identifier: MPL-2.0

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use futures_util::StreamExt;
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::version::USER_AGENT;

const SINGBOX_RELEASES_API: &str = "https://api.github.com/repos/SagerNet/sing-box/releases";
const XRAY_RELEASE_BASE_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download";
const MAX_ARCHIVE_BYTES: usize = 256 << 20;
const MAX_EXTRACT_BYTES: u64 = 128 << 20;

fn current_goos() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
}

fn current_goarch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "arm") {
        "armv7"
    } else {
        std::env::consts::ARCH
    }
}

fn singbox_asset_name(version: &str, os: &str, arch: &str) -> String {
    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    format!("sing-box-{version}-{os}-{arch}.{ext}")
}

fn xray_asset_name(os: &str, arch: &str) -> String {
    match (os, arch) {
        ("linux", "amd64") => "Xray-linux-64.zip".into(),
        ("linux", "arm64") => "Xray-linux-arm64-v8a.zip".into(),
        ("darwin", "amd64") => "Xray-macos-64.zip".into(),
        ("darwin", "arm64") => "Xray-macos-arm64-v8a.zip".into(),
        ("windows", "amd64") => "Xray-windows-64.zip".into(),
        ("windows", "arm64") => "Xray-windows-arm64-v8a.zip".into(),
        _ => format!("Xray-{os}-{arch}.zip"),
    }
}

fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent(USER_AGENT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize, Clone)]
struct GhAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    digest: String,
}

/// Downloads, SHA-256 verifies, and extracts `sing-box` into `destination`.
/// Returns `(binary_path, resolved_version_tag)`.
pub async fn download_singbox(
    client: Option<&reqwest::Client>,
    destination: &Path,
    requested_version: &str,
) -> Result<(PathBuf, String), String> {
    let owned_client;
    let client = match client {
        Some(c) => c,
        None => {
            owned_client = default_http_client();
            &owned_client
        }
    };
    let ver_re = Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+$").unwrap();
    let dig_re = Regex::new(r"^[a-f0-9]{64}$").unwrap();

    let latest = requested_version.is_empty() || requested_version == "latest";
    let mut version = requested_version.trim_start_matches('v').to_string();
    if !latest && !ver_re.is_match(&version) {
        return Err("invalid sing-box version".into());
    }
    let endpoint = if latest {
        format!("{SINGBOX_RELEASES_API}/latest")
    } else {
        format!("{SINGBOX_RELEASES_API}/tags/v{version}")
    };
    let resp = client
        .get(&endpoint)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("resolve sing-box release: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "resolve sing-box release: HTTP {}",
            resp.status().as_u16()
        ));
    }
    let meta: GhRelease = resp
        .json()
        .await
        .map_err(|e| format!("decode sing-box release metadata: {e}"))?;
    if latest {
        version = meta.tag_name.trim_start_matches('v').to_string();
    }
    if !ver_re.is_match(&version) {
        return Err(format!(
            "invalid sing-box release version {:?}",
            meta.tag_name
        ));
    }

    let os = current_goos();
    let arch = current_goarch();
    let asset_name = singbox_asset_name(&version, os, arch);
    let asset = meta
        .assets
        .into_iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| format!("sing-box release asset unavailable for {asset_name}"))?;
    if asset.browser_download_url.is_empty() {
        return Err(format!(
            "sing-box release asset URL missing for {asset_name}"
        ));
    }
    let expected_digest = asset
        .digest
        .to_ascii_lowercase()
        .trim_start_matches("sha256:")
        .to_string();
    if !dig_re.is_match(&expected_digest) {
        return Err(format!(
            "sing-box release has no SHA-256 digest for {asset_name}"
        ));
    }

    let archive_path = download_to_temp_verified(
        client,
        &asset.browser_download_url,
        &expected_digest,
        if asset.name.ends_with(".zip") {
            "zip"
        } else {
            "tar.gz"
        },
    )
    .await?;

    let bin_name = if os == "windows" {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let dest_bin = destination.join(bin_name);
    let extract_res = (|| -> Result<(), String> {
        fs::create_dir_all(destination).map_err(|e| e.to_string())?;
        if archive_path.to_string_lossy().ends_with(".zip") {
            extract_zip_single(&archive_path, &dest_bin, bin_name)?;
        } else {
            extract_targz_single(&archive_path, &dest_bin, bin_name)?;
        }
        make_executable(&dest_bin)?;
        Ok(())
    })();
    let _ = fs::remove_file(&archive_path);
    extract_res?;
    Ok((dest_bin, format!("v{version}")))
}

/// Downloads, SHA-256 verifies via `.dgst`, and extracts `xray` into `dest_dir`.
pub async fn download_xray(
    client: Option<&reqwest::Client>,
    dest_dir: &Path,
    version: &str,
) -> Result<PathBuf, String> {
    let owned_client;
    let client = match client {
        Some(c) => c,
        None => {
            owned_client = default_http_client();
            &owned_client
        }
    };
    let base = if version.is_empty() || version == "latest" {
        XRAY_RELEASE_BASE_URL.to_string()
    } else {
        let re = Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+$").unwrap();
        if !re.is_match(version) {
            return Err("invalid release version".into());
        }
        format!("https://github.com/XTLS/Xray-core/releases/download/{version}")
    };
    let os = current_goos();
    let arch = current_goarch();
    let asset = xray_asset_name(os, arch);
    let url = format!("{base}/{asset}");

    // Fetch digest file first
    let dgst_resp = client
        .get(format!("{url}.dgst"))
        .send()
        .await
        .map_err(|e| format!("checksum unavailable: {e}"))?;
    if !dgst_resp.status().is_success() {
        return Err(format!("checksum HTTP {}", dgst_resp.status().as_u16()));
    }
    let dgst_text = dgst_resp
        .text()
        .await
        .map_err(|e| format!("read checksum: {e}"))?;
    let hex_re = Regex::new(r"[a-fA-F0-9]{64}").unwrap();
    let mut expected = String::new();
    for line in dgst_text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("sha256") || lower.contains("sha2-256") {
            if let Some(m) = hex_re.find_iter(line).last() {
                expected = m.as_str().to_ascii_lowercase();
            }
        }
    }
    if expected.is_empty() {
        return Err("SHA-256 checksum mismatch or missing".into());
    }

    let archive_path = download_to_temp_verified(client, &url, &expected, "zip").await?;
    let extract_res = (|| -> Result<PathBuf, String> {
        fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
        extract_xray_zip(&archive_path, dest_dir)?;
        let bin_name = if os == "windows" { "xray.exe" } else { "xray" };
        let bin_path = dest_dir.join(bin_name);
        make_executable(&bin_path)?;
        Ok(fs::canonicalize(&bin_path).unwrap_or(bin_path))
    })();
    let _ = fs::remove_file(&archive_path);
    extract_res
}

async fn download_to_temp_verified(
    client: &reqwest::Client,
    url: &str,
    expected_sha256_hex: &str,
    ext: &str,
) -> Result<PathBuf, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download HTTP {}", resp.status().as_u16()));
    }
    let tmp_path = std::env::temp_dir().join(format!(
        "prismray-dl-{}-{}.{ext}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let mut file = File::create(&tmp_path).map_err(|e| format!("create temp file: {e}"))?;
    let mut hasher = Sha256::new();
    let mut total: usize = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("download read failed: {e}"));
            }
        };
        total += chunk.len();
        if total > MAX_ARCHIVE_BYTES {
            let _ = fs::remove_file(&tmp_path);
            return Err("download exceeds 256 MiB".into());
        }
        hasher.update(&chunk);
        if let Err(e) = file.write_all(&chunk) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write temp archive: {e}"));
        }
    }
    if let Err(e) = file.sync_all() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("sync temp archive: {e}"));
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha256_hex {
        let _ = fs::remove_file(&tmp_path);
        return Err("SHA-256 checksum mismatch".into());
    }
    Ok(tmp_path)
}

fn write_staged_binary<R: Read>(mut reader: R, destination: &Path) -> Result<(), String> {
    let dir = destination.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".core-stage-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        let mut limited = reader.by_ref().take(MAX_EXTRACT_BYTES);
        io::copy(&mut limited, &mut f).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        make_executable(&tmp)?;
        fs::rename(&tmp, destination).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn extract_targz_single(
    archive: &Path,
    destination: &Path,
    expected_name: &str,
) -> Result<(), String> {
    let file = File::open(archive).map_err(|e| e.to_string())?;
    let gz = GzDecoder::new(file);
    let mut tar = tar::Archive::new(gz);
    for entry in tar.entries().map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().map_err(|e| e.to_string())?;
        if path.file_name().and_then(|s| s.to_str()) == Some(expected_name) {
            return write_staged_binary(entry, destination);
        }
    }
    Err(format!("{expected_name} binary missing from tar archive"))
}

fn extract_zip_single(
    archive: &Path,
    destination: &Path,
    expected_name: &str,
) -> Result<(), String> {
    let file = File::open(archive).map_err(|e| e.to_string())?;
    let mut zr = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    for i in 0..zr.len() {
        let entry = zr.by_index(i).map_err(|e| e.to_string())?;
        if entry.is_dir() {
            continue;
        }
        let name = Path::new(entry.name()).file_name().and_then(|s| s.to_str());
        if name == Some(expected_name) {
            return write_staged_binary(entry, destination);
        }
    }
    Err(format!("{expected_name} binary missing from zip archive"))
}

fn extract_xray_zip(archive: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = File::open(archive).map_err(|e| e.to_string())?;
    let mut zr = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    for i in 0..zr.len() {
        let entry = zr.by_index(i).map_err(|e| e.to_string())?;
        if entry.is_dir() {
            continue;
        }
        let raw_name = entry.name();
        if raw_name.contains('/') || raw_name.contains('\\') || raw_name.contains("..") {
            continue;
        }
        if !matches!(raw_name, "xray" | "xray.exe" | "geoip.dat" | "geosite.dat") {
            continue;
        }
        let fpath = dest_dir.join(raw_name);
        write_staged_binary(entry, &fpath)?;
    }
    Ok(())
}

fn make_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(path, perms).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Reports whether `p` resides inside an ephemeral/immutable application bundle mount
/// (Linux AppImage `/tmp/.mount_*` or `$APPDIR`, or macOS `/Volumes/*` / `*.app/Contents/*`).
pub fn is_ephemeral_mount_path(p: &str) -> bool {
    let trimmed = p.trim();
    if trimmed.is_empty() {
        return false;
    }
    let clean = trimmed.replace('\\', "/");
    if clean.starts_with("/tmp/.mount_") {
        return true;
    }
    if clean.starts_with("/Volumes/") || clean.contains(".app/Contents/") {
        return true;
    }
    if let Ok(app_dir) = std::env::var("APPDIR") {
        let app_clean = app_dir.trim().replace('\\', "/");
        let app_clean = app_clean.trim_end_matches('/');
        if !app_clean.is_empty()
            && (clean == app_clean || clean.starts_with(&format!("{app_clean}/")))
        {
            return true;
        }
    }
    false
}

/// Copies a bundled core binary out of an ephemeral mount into `<data_dir>/cores/<core_name>/bundled/<basename>`.
/// Reuses existing destination untouched if SHA-256 matches so Linux `setcap` capabilities persist across restarts.
pub fn stage_ephemeral_core(
    src_path: &str,
    data_dir: &str,
    core_name: &str,
) -> Result<String, String> {
    if !is_ephemeral_mount_path(src_path) {
        return Ok(src_path.to_string());
    }
    let mut base_data = data_dir.trim().to_string();
    if base_data.is_empty() || base_data == "." {
        if let Ok(home) = std::env::var("HOME") {
            base_data = Path::new(&home)
                .join(".cache/prismray")
                .to_string_lossy()
                .into_owned();
        } else {
            return Err(format!(
                "cannot stage ephemeral core {src_path} without a persistent data directory"
            ));
        }
    }
    let base_name = Path::new(src_path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(core_name);
    let dst_dir = Path::new(&base_data)
        .join("cores")
        .join(core_name)
        .join("bundled");
    fs::create_dir_all(&dst_dir).map_err(|e| format!("create staged core dir: {e}"))?;
    let dst_path = dst_dir.join(base_name);

    let src_hash = file_sha256_hex(Path::new(src_path))
        .map_err(|e| format!("hash bundled core {src_path}: {e}"))?;
    if dst_path.is_file() {
        if let Ok(dst_hash) = file_sha256_hex(&dst_path) {
            if dst_hash == src_hash {
                return Ok(dst_path.to_string_lossy().into_owned());
            }
        }
    }

    let tmp_path = dst_dir.join(format!("{base_name}.tmp.{}", std::process::id()));
    let copy_res = (|| -> Result<(), String> {
        fs::copy(src_path, &tmp_path).map_err(|e| e.to_string())?;
        make_executable(&tmp_path)?;
        fs::rename(&tmp_path, &dst_path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    copy_res?;
    Ok(dst_path.to_string_lossy().into_owned())
}

pub fn file_sha256_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
