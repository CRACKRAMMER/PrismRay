# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from release import (
    PLATFORMS,
    absolutize_repo_links,
    android_variant,
    collect,
    extract_changelog_section,
    render_release_notes,
    validate_version,
    versioned_asset_name,
)


class ReleaseTests(unittest.TestCase):
    def test_complete_assets_and_latest_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            downloads = root / 'downloads'
            downloads.mkdir()
            for platform, suffixes in PLATFORMS.items():
                for attempt in (1, 2):
                    folder = downloads / f'prismray-{platform}-abc-{attempt}'
                    folder.mkdir()
                    for suffix in suffixes:
                        (folder / f'prismray-{platform}{suffix}').write_bytes(str(attempt).encode())
            assets = collect(downloads, root / 'out', 'abc', 'v2.1.0')
            expected_count = sum(len(suffixes) for suffixes in PLATFORMS.values()) + 1
            self.assertEqual(len(assets), expected_count)
            self.assertEqual(assets[0].name, versioned_asset_name('v2.1.0', 'linux-x64', '-full.deb'))
            self.assertEqual(assets[0].read_bytes(), b'2')
            self.assertEqual(assets[-1].name, 'SHA256SUMS.txt')
            checksum_text = assets[-1].read_text(encoding='utf-8')
            self.assertIn(f'{hashlib.sha256(b"2").hexdigest()}  prismray-v2.1.0-linux-x64-full.AppImage', checksum_text)
            self.assertIn(f'{hashlib.sha256(b"2").hexdigest()}  prismray-v2.1.0-headless-linux-arm64.tar.gz', checksum_text)
            self.assertIn(f'{hashlib.sha256(b"2").hexdigest()}  prismray-v2.1.0-android-arm64.apk', checksum_text)

    def test_incomplete_build_cannot_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                collect(root, root / 'out', 'abc', 'v2.1.0')
            self.assertFalse((root / 'out').exists())
            with self.assertRaises(ValueError):
                collect(root, root / 'out', 'abc', 'main')

    def test_android_signing_note_matches_selected_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for attempt, build_type in [(9, 'debug'), (10, 'release')]:
                folder = root / f'prismray-android-arm64-abc-{attempt}'
                folder.mkdir()
                marker = folder / 'prismray-android-arm64.variant'
                with self.assertRaises(ValueError):
                    android_variant(root, 'abc')
                marker.write_text('unverified\n')
                with self.assertRaises(ValueError):
                    android_variant(root, 'abc')
                marker.write_text(f'{build_type}\n')
                variant = android_variant(root, 'abc')
                self.assertEqual(variant, build_type)
                notes = render_release_notes(root, 'v2.0.1', 'abc', android_build_type=variant)
                self.assertEqual('使用正式签名' in notes, build_type == 'release')
                self.assertEqual('uses release signing' in notes, build_type == 'release')
                self.assertEqual('使用调试签名' in notes, build_type == 'debug')
                self.assertEqual('debug-signed' in notes, build_type == 'debug')
                self.assertEqual(notes.count('sha256sum -c --ignore-missing ARCH-SHA256SUMS.txt'), 2)
                self.assertEqual(notes.count('sha256sum -c --ignore-missing SHA256SUMS.txt'), 2)

    def test_tag_must_match_all_versions(self):
        root = Path(__file__).resolve().parents[1]
        version = json.loads((root / 'frontend/package.json').read_text())['version']
        validate_version(root, 'v' + version)
        with self.assertRaises(ValueError):
            validate_version(root, 'v999.0.0')
        with self.assertRaises(ValueError):
            validate_version(root, 'main')

    def test_extract_changelog_section_exact_and_prerelease_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            changelog = Path(directory) / 'CHANGELOG.md'
            changelog.write_text(
                '# Changelog\n\n'
                '## [1.2.0] - 2026-12-06\n\n'
                '- Feature A\n\n'
                '## [1.1.0] - 2026-11-28\n\n'
                '- Older feature\n',
                encoding='utf-8',
            )
            exact = extract_changelog_section(changelog, 'v1.2.0')
            self.assertIn('- Feature A', exact)
            self.assertNotIn('Older feature', exact)
            prerelease = extract_changelog_section(changelog, 'v1.2.0-rc.1')
            self.assertEqual(prerelease, exact)
            self.assertEqual(extract_changelog_section(changelog, 'v9.9.9'), '')

    def test_absolutize_repo_links(self):
        src = 'See [deploy](scripts/deploy-openwrt.sh), [web](https://example.com), and [sec](#top).'
        out = absolutize_repo_links(src, 'CRACKRAMMER/PrismRay', 'v1.2.0')
        self.assertIn('https://github.com/CRACKRAMMER/PrismRay/blob/v1.2.0/scripts/deploy-openwrt.sh', out)
        self.assertIn('[web](https://example.com)', out)
        self.assertIn('[sec](#top)', out)

    def test_render_bilingual_release_notes_from_repo(self):
        root = Path(__file__).resolve().parents[1]
        version = json.loads((root / 'frontend/package.json').read_text())['version']
        tag = 'v' + version
        notes = render_release_notes(root, tag, '0123456789abcdef0123456789abcdef01234567', 'CRACKRAMMER/PrismRay')
        self.assertIn(f'# PrismRay {tag}', notes)
        self.assertIn('## 简体中文', notes)
        self.assertIn('## English', notes)
        self.assertIn('安装包选型指南', notes)
        self.assertIn('Package Selection Guide', notes)
        self.assertIn('SHA256SUMS.txt', notes)
        self.assertIn(f'prismray-{tag}-linux-x64-full.{{deb,rpm,AppImage}}', notes)
        self.assertIn(f'prismray-{tag}-macos-arm64-full.dmg', notes)
        self.assertIn(f'prismray-{tag}-headless-linux-arm64.tar.gz', notes)
        self.assertIn(f'prismray-{tag}-android-arm64.apk', notes)
        self.assertIn('0123456789ab', notes)
        self.assertNotIn('版本亮点', notes)
        self.assertNotIn('### Highlights', notes)
        self.assertIn(f'https://github.com/CRACKRAMMER/PrismRay/blob/{tag}/scripts/deploy-openwrt.sh', notes)

    def test_render_bilingual_release_notes_fallback_when_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            notes = render_release_notes(Path(directory), 'v9.9.9', 'abcdef1234567890', 'example/PrismRay')
            self.assertIn('## 简体中文', notes)
            self.assertIn('## English', notes)
            self.assertIn('sing-box 1.14+', notes)
            deploy = '[`scripts/deploy-openwrt.sh`](https://github.com/example/PrismRay/blob/v9.9.9/scripts/deploy-openwrt.sh)'
            chinese, english = notes.split('## English\n')
            self.assertIn(deploy, chinese)
            self.assertIn(deploy, english)


if __name__ == "__main__":
    unittest.main()
