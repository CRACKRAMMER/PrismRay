#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Generate or update Homebrew Cask manifests for CRACKRAMMER/homebrew-tap."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys


DEFAULT_REPO = 'CRACKRAMMER/PrismRay'
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')


def normalize_version(raw: str) -> str:
    cleaned = raw.strip().lstrip('v')
    if not re.fullmatch(r'[0-9A-Za-z._+-]+', cleaned):
        raise ValueError(f'Invalid release version: {raw!r}')
    return cleaned


def parse_checksums_file(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        digest = parts[0].strip().lower()
        name = parts[1].strip().lstrip('*')
        if SHA256_RE.fullmatch(digest):
            mapping[Path(name).name] = digest
    return mapping


def resolve_macos_dmg(sums: dict[str, str], version: str, variant: str) -> tuple[str, str]:
    """Resolve SHA-256 and Cask URL asset template, preferring versioned release names."""
    ver = normalize_version(version)
    versioned_file = f'prismray-v{ver}-macos-arm64-{variant}.dmg'
    versioned_template = f'prismray-v#{{version}}-macos-arm64-{variant}.dmg'
    legacy_file = f'prismray-macos-arm64-{variant}.dmg'
    if versioned_file in sums:
        return sums[versioned_file], versioned_template
    if legacy_file in sums:
        return sums[legacy_file], legacy_file
    return '', versioned_template


def _escape_ruby_str(value: str) -> str:
    """Escape backslashes, double quotes, and Ruby string interpolation markers."""
    return (
        value.replace('\\', '\\\\')
        .replace('"', '\\"')
        .replace('#{', '\\#{')
        .replace('\r', '')
        .replace('\n', ' ')
    )


def _validate_slug(value: str, label: str) -> str:
    cleaned = value.strip()
    if not re.fullmatch(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+', cleaned):
        raise ValueError(f'Invalid {label}: {value!r}')
    return cleaned


def _resolve_tap_slug(tap_repo: str | None, repo: str) -> str:
    if tap_repo and tap_repo.strip():
        owner, name = _validate_slug(tap_repo, 'tap repository').split('/', 1)
        if name.startswith('homebrew-'):
            name = name[len('homebrew-'):]
        if not name:
            raise ValueError(f'Invalid tap repository name: {tap_repo!r}')
        return f'{owner}/{name}'
    owner = _validate_slug(repo, 'repository').split('/', 1)[0]
    return f'{owner}/tap'


def render_cask(
    *,
    token: str,
    version: str,
    sha256: str,
    asset_name: str,
    conflict_token: str,
    desc: str,
    repo: str = DEFAULT_REPO,
    tap_repo: str | None = None,
) -> str:
    ver = normalize_version(version)
    digest = sha256.strip().lower()
    if not SHA256_RE.fullmatch(digest):
        raise ValueError(f'Invalid SHA-256 for {token}: {sha256!r}')
    safe_repo = _validate_slug(repo, 'repository')
    safe_token = _escape_ruby_str(token)
    safe_conflict = _escape_ruby_str(conflict_token)
    safe_desc = _escape_ruby_str(desc)
    if any(ch in asset_name for ch in ('"', '\\', '\r', '\n')) or '#{' in asset_name.replace('#{version}', ''):
        raise ValueError(f'Invalid asset_name: {asset_name!r}')

    tap_slug = _resolve_tap_slug(tap_repo, safe_repo)
    return f'''cask "{safe_token}" do
  version "{ver}"
  sha256 "{digest}"

  url "https://github.com/{safe_repo}/releases/download/v#{{version}}/{asset_name}"
  name "PrismRay"
  desc "{safe_desc}"
  homepage "https://github.com/{safe_repo}"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: ">= :monterey"
  conflicts_with cask: "{safe_conflict}"

  app "PrismRay.app"

  zap trash: [
    "~/Library/Application Support/prismray",
    "~/Library/Caches/com.crackrammer.prismray",
    "~/Library/Preferences/com.crackrammer.prismray.plist",
    "~/Library/Saved Application State/com.crackrammer.prismray.savedState",
    "~/Library/WebKit/com.crackrammer.prismray",
  ]

  caveats <<~EOS
    PrismRay is an open-source release without Apple Developer ID notarization.
    If macOS Gatekeeper blocks the first launch, run:
      xattr -dr com.apple.quarantine "/Applications/PrismRay.app"
    Or install directly with:
      brew install --cask --no-quarantine {tap_slug}/{safe_token}
  EOS
end
'''


def update_tap_casks(
    *,
    tap_dir: Path,
    version: str,
    sha256_full: str = '',
    sha256_lite: str = '',
    asset_full: str = 'prismray-v#{version}-macos-arm64-full.dmg',
    asset_lite: str = 'prismray-v#{version}-macos-arm64-lite.dmg',
    repo: str = DEFAULT_REPO,
    tap_repo: str | None = None,
) -> list[Path]:
    casks_dir = tap_dir / 'Casks'
    casks_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    if sha256_full:
        full_path = casks_dir / 'prismray.rb'
        full_path.write_text(
            render_cask(
                token='prismray',
                version=version,
                sha256=sha256_full,
                asset_name=asset_full,
                conflict_token='prismray-lite',
                desc='Cross-platform dual-core proxy client (Full edition with bundled sing-box & Xray)',
                repo=repo,
                tap_repo=tap_repo,
            ),
            encoding='utf-8',
        )
        written.append(full_path)

    if sha256_lite:
        lite_path = casks_dir / 'prismray-lite.rb'
        lite_path.write_text(
            render_cask(
                token='prismray-lite',
                version=version,
                sha256=sha256_lite,
                asset_name=asset_lite,
                conflict_token='prismray',
                desc='Cross-platform dual-core proxy client (Lite edition, downloads cores on demand)',
                repo=repo,
                tap_repo=tap_repo,
            ),
            encoding='utf-8',
        )
        written.append(lite_path)

    if not written:
        raise ValueError('No macOS DMG SHA-256 provided; nothing to write')
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tap-dir', type=Path, required=True, help='Root directory of homebrew-tap checkout')
    parser.add_argument('--version', required=True, help='Release version (e.g. 1.0.0 or v1.0.0)')
    parser.add_argument('--repo', default=DEFAULT_REPO, help='GitHub owner/repo hosting release DMGs')
    parser.add_argument('--tap-repo', default='', help='Optional tap GitHub owner/homebrew-<name> slug for caveats')
    parser.add_argument('--checksums', type=Path, default=None, help='Path to SHA256SUMS.txt containing macOS DMGs')
    parser.add_argument('--sha256-full', default='', help='Explicit SHA-256 for macOS Full DMG')
    parser.add_argument('--sha256-lite', default='', help='Explicit SHA-256 for macOS Lite DMG')
    args = parser.parse_args(argv)

    sha_full = args.sha256_full.strip()
    sha_lite = args.sha256_lite.strip()
    asset_full = 'prismray-v#{version}-macos-arm64-full.dmg'
    asset_lite = 'prismray-v#{version}-macos-arm64-lite.dmg'
    if args.checksums is not None:
        sums = parse_checksums_file(args.checksums)
        found_full, asset_full = resolve_macos_dmg(sums, args.version, 'full')
        found_lite, asset_lite = resolve_macos_dmg(sums, args.version, 'lite')
        sha_full = sha_full or found_full
        sha_lite = sha_lite or found_lite

    written = update_tap_casks(
        tap_dir=args.tap_dir,
        version=args.version,
        sha256_full=sha_full,
        sha256_lite=sha_lite,
        asset_full=asset_full,
        asset_lite=asset_lite,
        repo=args.repo,
        tap_repo=args.tap_repo or None,
    )
    for path in written:
        print(path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
