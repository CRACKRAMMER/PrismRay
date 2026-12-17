// SPDX-License-Identifier: MPL-2.0

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use futures_util::StreamExt;
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::fileutil;
use crate::version::USER_AGENT;

const SINGBOX_RELEASES_API: &str = "https://api.github.com/repos/SagerNet/sing-box/releases";
const XRAY_RELEASE_BASE_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download";
const MAX_ARCHIVE_BYTES: usize = 256 << 20;
const MAX_EXTRACT_BYTES: u64 = 128 << 20;

/// Validates that a core download or redirect target is HTTPS on an official GitHub host.
pub fn validate_github_download_url(raw: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(raw.trim()).map_err(|_| "invalid GitHub download URL".to_string())?;
    if u.scheme() != "https" {
        return Err("core download URL must use https".into());
    }
    let host = u
        .host_str()
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let allowed = matches!(
        host.as_str(),
        "api.github.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "codeload.github.com"
            | "raw.githubusercontent.com"
    ) || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(format!("untrusted download host {host:?}"));
    }
    Ok(u)
}

async fn github_safe_get(
    client: &reqwest::Client,
    raw_url: &str,
    accept: Option<&str>,
) -> Result<reqwest::Response, String> {
    let mut current = validate_github_download_url(raw_url)?;
    for hop in 0..=5usize {
        let mut req = client
            .get(current.as_str())
            .header("User-Agent", USER_AGENT);
        if let Some(acc) = accept {
            if !acc.is_empty() {
                req = req.header("Accept", acc);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("download failed: {e}"))?;
        if resp.status().is_redirection() {
            if hop >= 5 {
                return Err("too many redirects".into());
            }
            let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok(resp);
            };
            let next = current
                .join(loc)
                .map_err(|_| "invalid redirect location".to_string())?;
            current = validate_github_download_url(next.as_str())?;
            continue;
        }
        return Ok(resp);
    }
    Err("too many redirects".into())
}

struct TempArchiveFile {
    path: PathBuf,
    file: File,
}

impl Drop for TempArchiveFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn open_exclusive_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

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
    let resp = github_safe_get(client, &endpoint, Some("application/vnd.github+json"))
        .await
        .map_err(|e| format!("resolve sing-box release: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "resolve sing-box release: HTTP {}",
            resp.status().as_u16()
        ));
    }
    let meta_bytes = crate::api::ssrf::read_response_limited(resp, 4 << 20)
        .await
        .map_err(|e| format!("read sing-box release metadata: {e}"))?;
    let meta: GhRelease = serde_json::from_slice(&meta_bytes)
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
    validate_github_download_url(&asset.browser_download_url)?;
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

    let is_zip = asset.name.ends_with(".zip");
    let mut archive = download_to_temp_verified(
        client,
        destination,
        &asset.browser_download_url,
        &expected_digest,
        if is_zip { "zip" } else { "tar.gz" },
    )
    .await?;

    let bin_name = if os == "windows" {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let dest_bin = destination.join(bin_name);
    fs::create_dir_all(destination).map_err(|e| e.to_string())?;
    archive
        .file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind verified archive: {e}"))?;
    if is_zip {
        extract_zip_single(&mut archive.file, &dest_bin, bin_name)?;
    } else {
        extract_targz_single(&mut archive.file, &dest_bin, bin_name)?;
    }
    make_executable(&dest_bin)?;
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
    let dgst_resp = github_safe_get(client, &format!("{url}.dgst"), None)
        .await
        .map_err(|e| format!("checksum unavailable: {e}"))?;
    if !dgst_resp.status().is_success() {
        return Err(format!("checksum HTTP {}", dgst_resp.status().as_u16()));
    }
    let dgst_bytes = crate::api::ssrf::read_response_limited(dgst_resp, 64 << 10)
        .await
        .map_err(|e| format!("read checksum: {e}"))?;
    let dgst_text = String::from_utf8_lossy(&dgst_bytes);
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

    let mut archive = download_to_temp_verified(client, dest_dir, &url, &expected, "zip").await?;
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    archive
        .file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind verified archive: {e}"))?;
    extract_xray_zip(&mut archive.file, dest_dir)?;
    let bin_name = if os == "windows" { "xray.exe" } else { "xray" };
    let bin_path = dest_dir.join(bin_name);
    make_executable(&bin_path)?;
    Ok(fs::canonicalize(&bin_path).unwrap_or(bin_path))
}

async fn download_to_temp_verified(
    client: &reqwest::Client,
    staging_parent: &Path,
    url: &str,
    expected_sha256_hex: &str,
    ext: &str,
) -> Result<TempArchiveFile, String> {
    let resp = github_safe_get(client, url, None).await?;
    if !resp.status().is_success() {
        return Err(format!("download HTTP {}", resp.status().as_u16()));
    }
    let stage_dir = staging_parent.join(".tmp-dl");
    fileutil::ensure_private_dir(&stage_dir).map_err(|e| format!("create staging dir: {e}"))?;
    let tmp_path = stage_dir.join(format!(
        "prismray-dl-{}-{:016x}.{ext}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let file = open_exclusive_private(&tmp_path).map_err(|e| format!("create temp file: {e}"))?;
    let mut tmp = TempArchiveFile {
        path: tmp_path,
        file,
    };
    let mut hasher = Sha256::new();
    let mut total: usize = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("download read failed: {e}"))?;
        total += chunk.len();
        if total > MAX_ARCHIVE_BYTES {
            return Err("download exceeds 256 MiB".into());
        }
        hasher.update(&chunk);
        tmp.file
            .write_all(&chunk)
            .map_err(|e| format!("write temp archive: {e}"))?;
    }
    tmp.file
        .sync_all()
        .map_err(|e| format!("sync temp archive: {e}"))?;
    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha256_hex {
        return Err("SHA-256 checksum mismatch".into());
    }
    Ok(tmp)
}

fn write_staged_file<R: Read>(
    mut reader: R,
    destination: &Path,
    executable: bool,
) -> Result<(), String> {
    let dir = destination.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".core-stage-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let res = (|| -> Result<(), String> {
        let mut f = open_exclusive_private(&tmp).map_err(|e| e.to_string())?;
        let mut limited = reader.by_ref().take(MAX_EXTRACT_BYTES + 1);
        let written = io::copy(&mut limited, &mut f).map_err(|e| e.to_string())?;
        if written > MAX_EXTRACT_BYTES {
            return Err(format!(
                "extracted file exceeds {} MiB limit",
                MAX_EXTRACT_BYTES >> 20
            ));
        }
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        if executable {
            make_executable(&tmp)?;
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
                    .map_err(|e| e.to_string())?;
            }
        }
        fs::rename(&tmp, destination).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn extract_targz_single(
    archive: &mut File,
    destination: &Path,
    expected_name: &str,
) -> Result<(), String> {
    let gz = GzDecoder::new(archive);
    let mut tar = tar::Archive::new(gz);
    for entry in tar.entries().map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().map_err(|e| e.to_string())?;
        if path.file_name().and_then(|s| s.to_str()) == Some(expected_name) {
            return write_staged_file(entry, destination, true);
        }
    }
    Err(format!("{expected_name} binary missing from tar archive"))
}

fn extract_zip_single(
    archive: &mut File,
    destination: &Path,
    expected_name: &str,
) -> Result<(), String> {
    let mut zr = zip::ZipArchive::new(archive).map_err(|e| e.to_string())?;
    for i in 0..zr.len() {
        let entry = zr.by_index(i).map_err(|e| e.to_string())?;
        if entry.is_dir() {
            continue;
        }
        let name = Path::new(entry.name()).file_name().and_then(|s| s.to_str());
        if name == Some(expected_name) {
            return write_staged_file(entry, destination, true);
        }
    }
    Err(format!("{expected_name} binary missing from zip archive"))
}

fn extract_xray_zip(archive: &mut File, dest_dir: &Path) -> Result<(), String> {
    let mut zr = zip::ZipArchive::new(archive).map_err(|e| e.to_string())?;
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
        let is_exe = matches!(raw_name, "xray" | "xray.exe");
        let fpath = dest_dir.join(raw_name);
        write_staged_file(entry, &fpath, is_exe)?;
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

    let tmp_path = dst_dir.join(format!(
        "{base_name}.tmp.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let copy_res = (|| -> Result<(), String> {
        let mut src = File::open(src_path).map_err(|e| e.to_string())?;
        let mut dst = open_exclusive_private(&tmp_path).map_err(|e| e.to_string())?;
        io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
        dst.sync_all().map_err(|e| e.to_string())?;
        drop(dst);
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
