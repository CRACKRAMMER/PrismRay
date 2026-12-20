# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from package_artifacts import PLATFORMS, package, select_android_apk


class PackageTests(unittest.TestCase):
    def fixture(self, root: Path, platform: str):
        target, suffixes = PLATFORMS[platform]
        (root / "nodes.json").write_text("private data")
        if platform == "android-arm64":
            apk_dir = (
                root
                / "frontend"
                / "src-tauri"
                / "gen"
                / "android"
                / "app"
                / "build"
                / "outputs"
                / "apk"
                / "universal"
                / "debug"
            )
            apk_dir.mkdir(parents=True)
            (apk_dir / "app-universal-debug.apk").write_bytes(b"apk-binary")
            return target, apk_dir
        bundle = root / "frontend" / "src-tauri" / "target" / target / "release" / "bundle"
        bundle.mkdir(parents=True)
        for suffix in suffixes:
            (bundle / f"installer{suffix}").write_bytes(f"installer-{suffix}".encode())
        return target, bundle

    def test_exports_standalone_installers_for_every_platform(self):
        for platform, (_, suffixes) in PLATFORMS.items():
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                target, _ = self.fixture(root, platform)
                results = package(root, platform, target)
                self.assertEqual([p.name for p in results], [f"prismray-{platform}{s}" for s in suffixes])
                for path in results:
                    self.assertTrue(path.is_file())
                    self.assertGreater(path.stat().st_size, 0)
                    if path.suffix == ".AppImage":
                        self.assertEqual(path.stat().st_mode & 0o777, 0o755)
                self.assertFalse((root / "artifacts" / "nodes.json").exists())

    def test_supports_lite_and_full_variants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, _ = self.fixture(root, "windows-x64")
            lite = package(root, "windows-x64", target, variant="lite")
            full = package(root, "windows-x64", target, variant="full")
            self.assertEqual([p.name for p in lite], ["prismray-windows-x64-lite.exe", "prismray-windows-x64-lite.msi"])
            self.assertEqual([p.name for p in full], ["prismray-windows-x64-full.exe", "prismray-windows-x64-full.msi"])

    def test_missing_installer_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, bundle = self.fixture(root, "linux-x64")
            (bundle / "installer.rpm").unlink()
            with self.assertRaises(FileNotFoundError):
                package(root, "linux-x64", target)

    def test_missing_windows_msi_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, bundle = self.fixture(root, "windows-x64")
            (bundle / "installer.msi").unlink()
            with self.assertRaises(FileNotFoundError):
                package(root, "windows-x64", target)

    def test_missing_android_apk_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, apk_dir = self.fixture(root, "android-arm64")
            (apk_dir / "app-universal-debug.apk").unlink()
            with self.assertRaises(FileNotFoundError):
                package(root, "android-arm64", target)

    def test_android_package_requires_requested_variant_and_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, debug_dir = self.fixture(root, "android-arm64")
            (root / "frontend/package.json").write_text('{"version":"2.0.1"}')
            release_dir = debug_dir.parent / "release"
            release_dir.mkdir()
            signed = release_dir / "app-universal-release.apk"
            with zipfile.ZipFile(signed, "w") as archive:
                for name in ("libfrontend_lib.so", "libsingbox.so", "libxray.so", "libhev-socks5-tunnel.so"):
                    archive.writestr(f"lib/arm64-v8a/{name}", b"fixture")
            (release_dir / "app-universal-release-unsigned.apk").write_bytes(b"unsigned")
            (release_dir / "app-x86_64-release.apk").write_bytes(b"other")
            element = {"outputFile": signed.name, "versionName": "2.0.1", "versionCode": 20_001_999}
            metadata = {
                "applicationId": "com.crackrammer.prismray",
                "variantName": "universalRelease",
                "elements": [element],
            }
            meta_path = release_dir / "output-metadata.json"
            meta_path.write_text(json.dumps(metadata))
            [exported] = package(root, "android-arm64", target, android_build_type="release")
            self.assertEqual(exported.read_bytes(), signed.read_bytes())
            for key, stale in [("versionName", "2.0.0"), ("versionCode", 20_001_001), ("outputFile", "other.apk")]:
                with self.subTest(key=key):
                    meta_path.write_text(json.dumps({**metadata, "elements": [{**element, key: stale}]}))
                    with self.assertRaises(FileNotFoundError):
                        package(root, "android-arm64", target, android_build_type="release")
            meta_path.write_text(json.dumps(metadata))
            with zipfile.ZipFile(signed, "a") as archive:
                archive.writestr("lib/arm64-v8a/libprismray.so", b"old")
            with self.assertRaisesRegex(ValueError, "legacy"):
                package(root, "android-arm64", target, android_build_type="release")
            with zipfile.ZipFile(signed, "w") as archive:
                archive.writestr("lib/x86_64/libfrontend_lib.so", b"other")
            with self.assertRaisesRegex(ValueError, "ARM64"):
                package(root, "android-arm64", target, android_build_type="release")
            signed.unlink()
            with self.assertRaises(FileNotFoundError):
                package(root, "android-arm64", target, android_build_type="release")
            self.assertEqual(
                select_android_apk(sorted(debug_dir.parent.rglob("*.apk")), "debug"),
                debug_dir / "app-universal-debug.apk",
            )

    def test_mismatched_target_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root, "windows-x64")
            with self.assertRaises(ValueError):
                package(root, "windows-x64", "aarch64-apple-darwin")


if __name__ == "__main__":
    unittest.main()
