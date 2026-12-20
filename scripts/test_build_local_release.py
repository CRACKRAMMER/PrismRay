# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_local_release as blr
import android_studio_dev
from release import validate_version


class BuildLocalReleaseVersioningTests(unittest.TestCase):
    def test_monotonic_version_code_ordering(self):
        legacy_v101 = 1_000_001
        local_101_1 = blr.compute_android_version_code('1.0.1', 1)
        local_101_2 = blr.compute_android_version_code('1.0.1', 2)
        release_101 = blr.compute_android_version_code('1.0.1', None)
        local_102_1 = blr.compute_android_version_code('1.0.2', 1)
        release_102 = blr.compute_android_version_code('1.0.2', None)
        self.assertLess(legacy_v101, local_101_1)
        self.assertLess(local_101_1, local_101_2)
        self.assertLess(local_101_2, release_101)
        self.assertLess(release_101, local_102_1)
        self.assertLess(local_102_1, release_102)
        self.assertEqual(local_102_1, 10_002_001)
        self.assertEqual(release_102, 10_002_999)

    def test_next_local_build_seq_increments_and_resets_on_version_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / '.local_build_seq.json'
            self.assertEqual(blr.next_local_build_seq(state, '1.0.1'), 1)
            self.assertEqual(blr.next_local_build_seq(state, '1.0.1'), 2)
            self.assertEqual(blr.next_local_build_seq(state, '1.0.2'), 1)

    def test_exhausted_local_seq_does_not_reuse_last_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / '.local_build_seq.json'
            state.write_text(json.dumps({'version': '1.0.1', 'seq': 998}))
            with self.assertRaises(ValueError):
                blr.next_local_build_seq(state, '1.0.1')
            self.assertEqual(blr.next_local_build_seq(state, '1.0.2'), 1)

    def test_bump_repo_version_syncs_all_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'frontend/src-tauri').mkdir(parents=True)
            (root / 'frontend/src/lib').mkdir(parents=True)
            (root / 'Cargo.toml').write_text(
                '[workspace]\nmembers = ["crates/prismray-core"]\n[workspace.package]\nversion = "1.0.1"\n',
                encoding='utf-8',
            )
            (root / 'frontend/package.json').write_text('{"name":"x","version":"1.0.1"}\n', encoding='utf-8')
            (root / 'frontend/package-lock.json').write_text(
                json.dumps({'name': 'x', 'version': '1.0.1', 'packages': {'': {'version': '1.0.1'}}}),
                encoding='utf-8',
            )
            (root / 'frontend/src-tauri/tauri.conf.json').write_text('{"version":"1.0.1"}\n', encoding='utf-8')
            (root / 'frontend/src-tauri/Cargo.toml').write_text(
                '[package]\nname = "prismray"\nversion = "1.0.1"\n[dependencies]\nfoo = { version = "0.1.0" }\n',
                encoding='utf-8',
            )
            registry = '[[package]]\nname = "prismray-core"\nversion = "0.9.0"\nsource = "registry+fixture"\n'
            for rel, app in [('Cargo.lock', 'prismray-server'), ('frontend/src-tauri/Cargo.lock', 'prismray')]:
                (root / rel).write_text(
                    f'[[package]]\nname = "{app}"\nversion = "1.0.1"\n\n'
                    '[[package]]\nname = "prismray-core"\nversion = "1.0.1"\n\n' + registry,
                    encoding='utf-8',
                )
            for app in ('prismray', 'prismray-server'):
                pkgbuild = root / 'packaging/arch' / app / 'PKGBUILD'
                pkgbuild.parent.mkdir(parents=True)
                pkgbuild.write_text('pkgver=1.0.1\n', encoding='utf-8')
            (root / 'frontend/src/lib/i18n.ts').write_text(
                '"app.version": "v1.0.1",\n"app.version": "v1.0.1",\n',
                encoding='utf-8',
            )

            updated = blr.bump_repo_version(root, 'v1.0.2')
            self.assertEqual(len(updated), 10)
            validate_version(root, 'v1.0.2')
            self.assertIn('"1.0.2"', (root / 'frontend/package.json').read_text(encoding='utf-8'))
            self.assertIn('version = "1.0.2"', (root / 'Cargo.toml').read_text(encoding='utf-8'))
            self.assertIn('version = "1.0.2"', (root / 'frontend/src-tauri/Cargo.toml').read_text(encoding='utf-8'))
            self.assertIn('version = "1.0.2"', (root / 'frontend/src-tauri/Cargo.lock').read_text(encoding='utf-8'))
            self.assertIn('foo = { version = "0.1.0" }', (root / 'frontend/src-tauri/Cargo.toml').read_text(encoding='utf-8'))
            self.assertIn('"v1.0.2"', (root / 'frontend/src/lib/i18n.ts').read_text(encoding='utf-8'))
            for rel in ('Cargo.lock', 'frontend/src-tauri/Cargo.lock'):
                lock = (root / rel).read_text(encoding='utf-8')
                self.assertEqual(lock.count('version = "1.0.2"'), 2)
                self.assertIn(registry, lock)
                for name in ('prismray-core', 'prismray' if rel.startswith('frontend') else 'prismray-server'):
                    stale = lock.replace(f'name = "{name}"\nversion = "1.0.2"', f'name = "{name}"\nversion = "1.0.1"')
                    (root / rel).write_text(stale, encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, name):
                        validate_version(root, 'v1.0.2')
                    (root / rel).write_text(lock, encoding='utf-8')
            blr.bump_repo_version(root, '1.0.3-local.1')
            validate_version(root, 'v1.0.3-local.1')
            (root / 'packaging/arch/prismray/PKGBUILD').write_text('pkgver=1.0.2\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'PKGBUILD'):
                validate_version(root, 'v1.0.3-local.1')

    def test_missing_path_package_stops_bump_before_any_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'frontend/src-tauri').mkdir(parents=True)
            (root / 'frontend/package.json').write_text('{"version":"1.0.1"}')
            (root / 'frontend/src-tauri/Cargo.lock').write_text('[[package]]\nname = "prismray"\nversion = "1.0.1"\n')
            with self.assertRaisesRegex(ValueError, 'prismray-core'):
                blr.bump_repo_version(root, '1.0.2')
            self.assertEqual((root / 'frontend/package.json').read_text(), '{"version":"1.0.1"}')

    def test_release_and_debug_apk_builds_pass_locked_to_cargo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            staged = root / 'frontend/src-tauri/gen/android/app/src/main/jniLibs/arm64-v8a'
            staged.mkdir(parents=True)
            for lib in ('libsingbox.so', 'libxray.so', 'libhev-socks5-tunnel.so'):
                (staged / lib).write_bytes(b'old')
            with (mock.patch.object(blr, 'ROOT', root),
                  mock.patch.object(blr, 'has_android_release_signing', return_value=True) as signing,
                  mock.patch.object(blr, 'read_repo_version', return_value='2.0.1'),
                  mock.patch.object(blr, 'run') as run):
                with self.assertRaises(FileNotFoundError):
                    blr.build_android_apk(root, local_build_seq=1)
                self.assertIn('--download', run.call_args_list[0].args[0])
                self.assertEqual(run.call_args.args[0][-2:], ['--', '--locked'])
                signing.return_value = False
                with self.assertRaises(FileNotFoundError):
                    blr.build_android_apk(root, local_build_seq=1)
                self.assertNotIn('--skip-cores', run.call_args.args[0])
            with (mock.patch.object(sys, 'argv', ['dev', '--abis', 'arm64-v8a']),
                  mock.patch.object(android_studio_dev, 'detect_android_sdk', return_value=root),
                  mock.patch.object(android_studio_dev, 'detect_ndk', return_value=root),
                  mock.patch.object(android_studio_dev, 'run') as run):
                android_studio_dev.main()
                self.assertIn('--download', run.call_args_list[0].args[0])
                self.assertEqual(run.call_args.args[0][-2:], ['--', '--locked'])

    def test_next_patch_version_upgrades_over_installed_release(self):
        self.assertEqual(blr.next_patch_version('2.0.0'), '2.0.1')
        self.assertEqual(blr.next_patch_version('1.2.9'), '1.2.10')
        release_200 = blr.compute_android_version_code('2.0.0', None)
        local_201_1 = blr.compute_android_version_code(blr.next_patch_version('2.0.0'), 1)
        release_201 = blr.compute_android_version_code('2.0.1', None)
        self.assertLess(release_200, local_201_1)
        self.assertLess(local_201_1, release_201)
        self.assertEqual(local_201_1, 20_001_001)

    def test_format_versioned_artifact_names(self):
        self.assertEqual(
            blr.format_versioned_artifact_name('1.0.1-local.1', 'android-arm64.apk'),
            'prismray-v1.0.1-local.1-android-arm64.apk',
        )
        self.assertEqual(
            blr.format_versioned_artifact_name('v1.0.2', 'linux-x64-full.AppImage'),
            'prismray-v1.0.2-linux-x64-full.AppImage',
        )
        self.assertEqual(
            blr.format_versioned_artifact_name('1.0.2', 'headless-linux-arm64.tar.gz'),
            'prismray-v1.0.2-headless-linux-arm64.tar.gz',
        )


if __name__ == '__main__':
    unittest.main()
