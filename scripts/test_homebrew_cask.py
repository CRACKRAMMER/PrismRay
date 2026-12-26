# SPDX-License-Identifier: MPL-2.0
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / 'scripts'))

import update_homebrew_cask as hb  # noqa: E402


class HomebrewCaskTests(unittest.TestCase):
    def test_parse_versioned_checksums_and_render_full_and_lite_casks(self):
        full_hash = 'a' * 64
        lite_hash = 'b' * 64
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums = tmp_path / 'SHA256SUMS.txt'
            sums.write_text(
                f'{full_hash}  prismray-v2.1.0-macos-arm64-full.dmg\n'
                f'{lite_hash}  prismray-v2.1.0-macos-arm64-lite.dmg\n'
                f'{"c" * 64}  prismray-v2.1.0-linux-x64-full.AppImage\n',
                encoding='utf-8',
            )
            tap_dir = tmp_path / 'homebrew-tap'
            rc = hb.main([
                '--tap-dir', str(tap_dir),
                '--version', 'v2.1.0',
                '--checksums', str(sums),
            ])
            self.assertEqual(rc, 0)

            full_rb = (tap_dir / 'Casks' / 'prismray.rb').read_text(encoding='utf-8')
            self.assertIn('cask "prismray" do', full_rb)
            self.assertIn('version "2.1.0"', full_rb)
            self.assertIn(f'sha256 "{full_hash}"', full_rb)
            self.assertIn('depends_on arch: :arm64', full_rb)
            self.assertIn(
                'url "https://github.com/CRACKRAMMER/PrismRay/releases/download/v#{version}/prismray-v#{version}-macos-arm64-full.dmg"',
                full_rb,
            )
            self.assertIn('conflicts_with cask: "prismray-lite"', full_rb)
            self.assertIn('xattr -dr com.apple.quarantine', full_rb)

            lite_rb = (tap_dir / 'Casks' / 'prismray-lite.rb').read_text(encoding='utf-8')
            self.assertIn('cask "prismray-lite" do', lite_rb)
            self.assertIn(f'sha256 "{lite_hash}"', lite_rb)
            self.assertIn(
                'url "https://github.com/CRACKRAMMER/PrismRay/releases/download/v#{version}/prismray-v#{version}-macos-arm64-lite.dmg"',
                lite_rb,
            )
            self.assertIn('conflicts_with cask: "prismray"', lite_rb)

    def test_legacy_unversioned_checksums_fallback(self):
        full_hash = 'd' * 64
        lite_hash = 'e' * 64
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums = tmp_path / 'SHA256SUMS.txt'
            sums.write_text(
                f'{full_hash}  prismray-macos-arm64-full.dmg\n'
                f'{lite_hash}  prismray-macos-arm64-lite.dmg\n',
                encoding='utf-8',
            )
            tap_dir = tmp_path / 'homebrew-tap'
            rc = hb.main([
                '--tap-dir', str(tap_dir),
                '--version', 'v2.0.1',
                '--checksums', str(sums),
            ])
            self.assertEqual(rc, 0)
            full_rb = (tap_dir / 'Casks' / 'prismray.rb').read_text(encoding='utf-8')
            self.assertIn(
                'url "https://github.com/CRACKRAMMER/PrismRay/releases/download/v#{version}/prismray-macos-arm64-full.dmg"',
                full_rb,
            )
            lite_rb = (tap_dir / 'Casks' / 'prismray-lite.rb').read_text(encoding='utf-8')
            self.assertIn(
                'url "https://github.com/CRACKRAMMER/PrismRay/releases/download/v#{version}/prismray-macos-arm64-lite.dmg"',
                lite_rb,
            )

    def test_rejects_invalid_sha_or_version(self):
        with self.assertRaises(ValueError):
            hb.normalize_version('1.0.0; rm -rf /')
        with self.assertRaises(ValueError):
            hb.render_cask(
                token='prismray',
                version='1.0.0',
                sha256='not-a-sha',
                asset_name='prismray-macos-arm64-full.dmg',
                conflict_token='prismray-lite',
                desc='test',
            )

    def test_custom_tap_repo_and_ruby_string_escaping(self):
        full_hash = 'f' * 64
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums = tmp_path / 'SHA256SUMS.txt'
            sums.write_text(
                f'{full_hash}  prismray-v2.1.0-macos-arm64-full.dmg\n',
                encoding='utf-8',
            )
            tap_dir = tmp_path / 'homebrew-custom'
            rc = hb.main([
                '--tap-dir', str(tap_dir),
                '--version', 'v2.1.0',
                '--repo', 'example/PrismRay',
                '--tap-repo', 'example/homebrew-custom',
                '--checksums', str(sums),
            ])
            self.assertEqual(rc, 0)
            full_rb = (tap_dir / 'Casks' / 'prismray.rb').read_text(encoding='utf-8')
            self.assertIn('brew install --cask --no-quarantine example/custom/prismray', full_rb)
            self.assertIn('homepage "https://github.com/example/PrismRay"', full_rb)

        escaped = hb.render_cask(
            token='prismray',
            version='2.1.0',
            sha256=full_hash,
            asset_name='prismray-v2.1.0-macos-arm64-full.dmg',
            conflict_token='prismray-lite',
            desc='Quote "here" and #{inject} \\ slash',
        )
        self.assertIn(r'desc "Quote \"here\" and \#{inject} \\ slash"', escaped)


if __name__ == '__main__':
    unittest.main()
