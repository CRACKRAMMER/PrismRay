#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Prepare complete release assets and create/update a bilingual draft GitHub prerelease."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

PLATFORMS = {
    'linux-x64': (
        '-full.deb', '-full.rpm', '-full.AppImage',
        '-lite.deb', '-lite.rpm', '-lite.AppImage',
    ),
    'windows-x64': (
        '-full.exe', '-full.msi',
        '-lite.exe', '-lite.msi',
    ),
    'macos-arm64': (
        '-full.dmg',
        '-lite.dmg',
    ),
    'headless-linux-x64': ('.tar.gz',),
    'headless-linux-arm64': ('.tar.gz',),
    'android-arm64': ('.apk',),
}

DEFAULT_REPO = 'CRACKRAMMER/PrismRay'
TAG_RE = re.compile(r'^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')
_RELATIVE_MD_LINK_RE = re.compile(r'\]\((?!https?://|mailto:|#)([^)\s]+)\)')
CARGO_LOCK_PACKAGES = {
    'Cargo.lock': ('prismray-core', 'prismray-server'),
    'frontend/src-tauri/Cargo.lock': ('prismray', 'prismray-core'),
}


def local_package_version(name: str) -> re.Pattern:
    """Match Cargo's generated local entries, excluding registry and git packages."""
    return re.compile(
        rf'^(\[\[package\]\]\nname = "{re.escape(name)}"\nversion = ")([^"\n]+)"$(?!\nsource\s*=)',
        re.M,
    )


def versioned_asset_name(tag: str, platform: str, suffix: str) -> str:
    """Format a versioned GitHub Release asset name such as prismray-v2.1.0-linux-x64-full.AppImage."""
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f'Expected a vMAJOR.MINOR.PATCH[-prerelease] tag, got {tag!r}')
    return f'prismray-{tag}-{platform}{suffix}'


def validate_version(root, tag):
    if not TAG_RE.fullmatch(tag):
        raise ValueError('Expected a vMAJOR.MINOR.PATCH[-prerelease] tag')
    expected = tag[1:]
    paths = ['frontend/package.json', 'frontend/src-tauri/tauri.conf.json']
    for path in paths:
        if json.loads((root / path).read_text(encoding='utf-8'))['version'] != expected:
            raise ValueError(f'{path} version does not match {tag}')
    lock = json.loads((root / 'frontend/package-lock.json').read_text(encoding='utf-8'))
    if lock['version'] != expected or lock['packages']['']['version'] != expected:
        raise ValueError('npm lockfile version does not match tag')
    cargo = (root / 'frontend/src-tauri/Cargo.toml').read_text(encoding='utf-8').split('[package]', 1)[1].split('\n[', 1)[0]
    match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    if not match or match[1] != expected:
        raise ValueError('Cargo package version does not match tag')
    ws_cargo = (root / 'Cargo.toml').read_text(encoding='utf-8').split('[workspace.package]', 1)[1].split('\n[', 1)[0]
    ws_match = re.search(r'^version\s*=\s*"([^"]+)"', ws_cargo, re.M)
    if not ws_match or ws_match[1] != expected:
        raise ValueError('Root Cargo.toml workspace version does not match tag')
    for path, names in CARGO_LOCK_PACKAGES.items():
        text = (root / path).read_text(encoding='utf-8')
        for name in names:
            versions = [m[2] for m in local_package_version(name).finditer(text)]
            if versions != [expected]:
                raise ValueError(f'{path} must contain exactly one local {name} at {expected}')
    for name in ('prismray', 'prismray-server'):
        path = f'packaging/arch/{name}/PKGBUILD'
        versions = re.findall(r'^pkgver=(\S+)$', (root / path).read_text(encoding='utf-8'), re.M)
        if versions != [expected.replace('-', '.')]:
            raise ValueError(f'{path} pkgver does not match {tag}')
    android_props = root / 'frontend/src-tauri/gen/android/app/tauri.properties'
    if android_props.is_file():
        props_versions = re.findall(
            r'^tauri\.android\.versionName=(.+)$',
            android_props.read_text(encoding='utf-8'),
            re.M,
        )
        if props_versions != [expected]:
            raise ValueError(f'frontend/src-tauri/gen/android/app/tauri.properties versionName does not match {tag}')
    gradle_file = root / 'frontend/src-tauri/gen/android/app/build.gradle.kts'
    if gradle_file.is_file():
        gradle_match = re.search(
            r'tauriProperties\.getProperty\("tauri\.android\.versionName",\s*"([^"]+)"\)\.trim\(\)\.ifEmpty\s*\{\s*"([^"]+)"\s*\}',
            gradle_file.read_text(encoding='utf-8'),
        )
        if not gradle_match or gradle_match.group(1) != expected or gradle_match.group(2) != expected:
            raise ValueError(f'frontend/src-tauri/gen/android/app/build.gradle.kts fallback versionName does not match {tag}')
    i18n_file = root / 'frontend/src/lib/i18n.ts'
    if i18n_file.is_file():
        i18n_versions = re.findall(
            r'"app\.version"\s*:\s*"v([^"]+)"',
            i18n_file.read_text(encoding='utf-8'),
        )
        if not i18n_versions or any(v != expected for v in i18n_versions):
            raise ValueError(f'frontend/src/lib/i18n.ts app.version does not match {tag}')


def extract_changelog_section(changelog_path: Path, tag: str) -> str:
    """Extract the markdown body under `## [<version>]` for `tag` (with base-version fallback)."""
    if not changelog_path.is_file():
        return ''
    text = changelog_path.read_text(encoding='utf-8')
    version = tag[1:] if tag.startswith('v') else tag
    candidates = [version]
    if '-' in version:
        candidates.append(version.split('-', 1)[0])
    for candidate in candidates:
        heading = re.search(rf'^## \[{re.escape(candidate)}\][^\n]*\n', text, re.M)
        if not heading:
            continue
        rest = text[heading.end():]
        next_heading = re.search(r'^## \[', rest, re.M)
        section = rest[:next_heading.start()] if next_heading else rest
        cleaned = section.strip()
        if cleaned:
            return cleaned
    return ''


def absolutize_repo_links(markdown: str, repo: str, ref: str) -> str:
    """Rewrite repository-relative markdown links so they stay clickable on GitHub Releases."""
    if not repo or not ref:
        return markdown

    def _replace(match: re.Match) -> str:
        target = match.group(1)
        while target.startswith('./'):
            target = target[2:]
        target = target.lstrip('/')
        return f'](https://github.com/{repo}/blob/{ref}/{target})'

    return _RELATIVE_MD_LINK_RE.sub(_replace, markdown)


def render_release_notes(
    root: Path, tag: str, sha: str, repo: str = DEFAULT_REPO, *, android_build_type: str = '',
) -> str:
    """Build bilingual (Simplified Chinese + English) GitHub release notes."""
    short_sha = sha[:12] if sha else ''
    signing_notes = {
        'release': ('Android APK 使用正式签名。', 'The Android APK uses release signing.'),
        'debug': ('Android APK 使用调试签名，仅供测试。', 'The Android APK is debug-signed for testing only.'),
        '': ('Android APK 的签名类型由构建任务记录。', 'The Android build records the APK signing mode.'),
    }
    if android_build_type not in signing_notes:
        raise ValueError(f'Unexpected Android build type {android_build_type!r}')
    zh_signing, en_signing = signing_notes[android_build_type]
    deploy_url = f'https://github.com/{repo}/blob/{tag}/scripts/deploy-openwrt.sh'
    zh_body = extract_changelog_section(root / 'CHANGELOG.zh-CN.md', tag)
    en_body = extract_changelog_section(root / 'CHANGELOG.md', tag)

    if not zh_body:
        zh_body = (
            '- **双核数据面**：`sing-box 1.14+` 主数据面协同按需唤醒的 `Xray-core v26+` 认证 SOCKS 协处理器。\n'
            '- **跨平台交付**：完整覆盖 Linux / Windows / macOS 桌面端、无桌面 Web / OpenWrt 路由器以及 Android ARM64 原生应用。'
        )
    if not en_body:
        en_body = (
            '- **Dual-Core runtime**: `sing-box 1.14+` primary data plane paired with an on-demand `Xray-core v26+` authenticated SOCKS coprocessor.\n'
            '- **Cross-platform delivery**: Covers Linux / Windows / macOS desktop, Headless Linux / OpenWrt web gateway, and Android ARM64 native VPN.'
        )

    zh_body = absolutize_repo_links(zh_body, repo, tag)
    en_body = absolutize_repo_links(en_body, repo, tag)

    return (
        f'# PrismRay {tag}\n\n'
        '[简体中文](#简体中文) · [English](#english)\n\n'
        f'> Source commit / 源码提交: `{short_sha}` (`{sha}`)\n\n'
        '---\n\n'
        '## 简体中文\n\n'
        f'{zh_body}\n\n'
        '### 安装包选型指南\n\n'
        '| 平台 | 推荐安装包 | 说明 |\n'
        '| :--- | :--- | :--- |\n'
        f'| **Linux x64（桌面端）** | `prismray-{tag}-linux-x64-full.{{deb,rpm,AppImage}}`<br>`prismray-{tag}-linux-x64-lite.{{deb,rpm,AppImage}}` | **Full 版**内置 `sing-box` + `Xray`，离线开箱即用；**Lite 版**为精简壳体，按需在线下载内核 |\n'
        f'| **Windows x64（桌面端）** | `prismray-{tag}-windows-x64-full.{{exe,msi}}`<br>`prismray-{tag}-windows-x64-lite.{{exe,msi}}` | 同上提供 Full（离线开箱）与 Lite（精简壳体）双版本 |\n'
        f'| **macOS ARM64（Apple Silicon）** | `prismray-{tag}-macos-arm64-full.dmg`<br>`prismray-{tag}-macos-arm64-lite.dmg` | 亦可通过 `brew install --cask --no-quarantine CRACKRAMMER/tap/prismray` 安装 |\n'
        f'| **Linux 无桌面 Web / 路由器** | `prismray-{tag}-headless-linux-x64.tar.gz`<br>`prismray-{tag}-headless-linux-arm64.tar.gz` | 内置静态 Rust 控制面 (`prismray-server`)、`sing-box` 与 Web 控制台。ARM64 OpenWrt 路由器亦可直接使用 [`scripts/deploy-openwrt.sh`]({deploy_url}) 部署 |\n'
        f'| **Android ARM64** | `prismray-{tag}-android-arm64.apk` | Rust 控制面内嵌于 `libfrontend_lib.so`（零后台子进程），内置 `libsingbox.so`、`libxray.so`、`libhev-socks5-tunnel.so` 与原生全流量 TUN VPN |\n\n'
        '### 完整性校验\n\n'
        '将上表中的安装包和 `SHA256SUMS.txt` 下载到同一目录后执行以下命令。\n\n'
        '```sh\n'
        'sha256sum -c --ignore-missing SHA256SUMS.txt\n'
        '```\n\n'
        'Arch Linux 的 `.pkg.tar.zst` 附件使用独立清单，下载后执行 `sha256sum -c --ignore-missing ARCH-SHA256SUMS.txt`。\n\n'
        '### 已知说明\n'
        '- 系统代理恢复、桌面/路由器 `TPROXY` 与特权 `TUN` 依赖宿主系统权限与具体硬件环境验证。\n'
        '- Windows 和 macOS 安装包的签名方式取决于构建时配置的证书。\n'
        f'- {zh_signing}\n'
        '- 应用内自动更新需配合独立部署的 HTTPS 清单与签名公钥。\n\n'
        '---\n\n'
        '## English\n\n'
        f'{en_body}\n\n'
        '### Package Selection Guide\n\n'
        '| Platform | Packages | Notes |\n'
        '| :--- | :--- | :--- |\n'
        f'| **Linux x64 (Desktop)** | `prismray-{tag}-linux-x64-full.{{deb,rpm,AppImage}}`<br>`prismray-{tag}-linux-x64-lite.{{deb,rpm,AppImage}}` | **Full** bundles `sing-box` + `Xray` (offline ready); **Lite** is shell-only and downloads cores on demand |\n'
        f'| **Windows x64 (Desktop)** | `prismray-{tag}-windows-x64-full.{{exe,msi}}`<br>`prismray-{tag}-windows-x64-lite.{{exe,msi}}` | Available in both **Full** (offline ready) and **Lite** (shell only) editions |\n'
        f'| **macOS ARM64 (Apple Silicon)** | `prismray-{tag}-macos-arm64-full.dmg`<br>`prismray-{tag}-macos-arm64-lite.dmg` | Also available via `brew install --cask --no-quarantine CRACKRAMMER/tap/prismray` |\n'
        f'| **Headless Linux / Routers** | `prismray-{tag}-headless-linux-x64.tar.gz`<br>`prismray-{tag}-headless-linux-arm64.tar.gz` | Embeds static Rust control plane (`prismray-server`), `sing-box`, and Web UI. OpenWrt ARM64 routers can also deploy directly via [`scripts/deploy-openwrt.sh`]({deploy_url}) |\n'
        f'| **Android ARM64** | `prismray-{tag}-android-arm64.apk` | In-process Rust control plane in `libfrontend_lib.so` (zero control-plane subprocess) + `libsingbox.so`, `libxray.so`, `libhev-socks5-tunnel.so`, and full-device TUN VPN |\n\n'
        '### Checksum Verification\n\n'
        'Download `SHA256SUMS.txt` alongside the packages in the table, then run the following command.\n\n'
        '```sh\n'
        'sha256sum -c --ignore-missing SHA256SUMS.txt\n'
        '```\n\n'
        'For Arch Linux `.pkg.tar.zst` attachments, download the separate checksum list and run `sha256sum -c --ignore-missing ARCH-SHA256SUMS.txt`.\n\n'
        '### Known Validation Limits\n'
        '- System proxy restoration, desktop/router `TPROXY`, and privileged `TUN` require platform-specific hardware testing.\n'
        '- Windows and macOS installer signing depends on the certificates configured for the build.\n'
        f'- {en_signing}\n'
        '- In-app updates require a separately configured HTTPS manifest and signing key.\n'
    )


def latest_artifact(downloads: Path, platform: str, sha: str) -> Path:
    # A rerun of only the release job can reuse earlier successful jobs in this run.
    pattern = re.compile(rf'prismray-{re.escape(platform)}-{re.escape(sha)}-(\d+)')
    candidates = [(int(m[1]), p) for p in downloads.iterdir() if p.is_dir() and (m := pattern.fullmatch(p.name))]
    if not candidates:
        raise ValueError(f'Missing artifact for {platform}')
    return max(candidates, key=lambda item: item[0])[1]


def android_variant(downloads: Path, sha: str) -> str:
    folder = latest_artifact(downloads, 'android-arm64', sha)
    marker = folder / 'prismray-android-arm64.variant'
    if not marker.is_file() or marker.is_symlink():
        raise ValueError('Missing Android build type in the selected artifact')
    variant = marker.read_text(encoding='utf-8').strip()
    if variant not in ('debug', 'release'):
        raise ValueError('Invalid Android build type in the selected artifact')
    return variant


def collect(downloads, output, sha, tag):
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f'Expected a vMAJOR.MINOR.PATCH[-prerelease] tag, got {tag!r}')
    selected = []
    for platform, suffixes in PLATFORMS.items():
        folder = latest_artifact(downloads, platform, sha)
        for suffix in suffixes:
            asset = folder / f'prismray-{platform}{suffix}'
            if not asset.is_file() or asset.is_symlink() or asset.stat().st_size == 0:
                raise ValueError(f'Missing or invalid package: {asset}')
            selected.append((asset, versioned_asset_name(tag, platform, suffix)))
    output.mkdir(parents=True, exist_ok=True)
    result = []
    for asset, dest_name in selected:
        dest = output / dest_name
        shutil.copyfile(asset, dest)
        if dest.suffix == '.AppImage':
            dest.chmod(0o755)
        result.append(dest)
    checksum = output / 'SHA256SUMS.txt'
    lines = []
    for asset in result:
        digest = hashlib.sha256()
        with asset.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(block)
        lines.append(f'{digest.hexdigest()}  {asset.name}\n')
    checksum.write_text(''.join(lines), encoding='utf-8')
    return result + [checksum]


def main():
    root = Path(__file__).resolve().parents[1]
    tag, sha = os.environ['GITHUB_REF_NAME'], os.environ['GITHUB_SHA']
    repo = os.environ.get('GITHUB_REPOSITORY', DEFAULT_REPO)
    validate_version(root, tag)
    if os.environ.get('RELEASE_VALIDATE_ONLY') == '1':
        render_release_notes(root, tag, sha, repo)
        return
    downloaded, output = root / 'release-downloads', root / 'release-assets'
    subprocess.run(['gh', 'run', 'download', os.environ['GITHUB_RUN_ID'], '--repo', repo,
                    '--pattern', f'prismray-*-{sha}-*', '--dir', str(downloaded)], check=True)
    rendered_notes = render_release_notes(root, tag, sha, repo, android_build_type=android_variant(downloaded, sha))
    assets = collect(downloaded, output, sha, tag)
    notes = output / 'RELEASE_NOTES.md'
    notes.write_text(rendered_notes, encoding='utf-8')
    existing = subprocess.run(['gh', 'release', 'view', tag, '--repo', repo, '--json', 'isDraft'], capture_output=True, text=True)
    if existing.returncode == 0:
        if not json.loads(existing.stdout)['isDraft']:
            raise RuntimeError('Refusing to modify an already published release')
        subprocess.run(['gh', 'release', 'edit', tag, '--repo', repo, '--target', sha, '--draft', '--prerelease',
                        '--title', f'PrismRay {tag}', '--notes-file', str(notes)], check=True)
        subprocess.run(['gh', 'release', 'upload', tag, '--repo', repo, '--clobber', *map(str, assets)], check=True)
    else:
        subprocess.run(['gh', 'release', 'create', tag, '--repo', repo, '--verify-tag', '--draft',
                        '--prerelease', '--title', f'PrismRay {tag}', '--notes-file', str(notes),
                        *map(str, assets)], check=True)


if __name__ == '__main__':
    main()
