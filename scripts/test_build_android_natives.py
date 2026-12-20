# SPDX-License-Identifier: MPL-2.0
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

import build_android_natives as ban
import stage_desktop_cores as sdc


class BuildAndroidNativesTests(unittest.TestCase):
    def test_android_staging_rebuilds_wrapper_and_uses_versioned_download_cache(self):
        def fake_build(abi, version, dest, **kwargs):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"\x7fELF" + version.encode())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jni = root / "jni" / "arm64-v8a"
            jni.mkdir(parents=True)
            for lib in ("libsingbox.so", "libxray.so", "libhev-socks5-tunnel.so"):
                (jni / lib).write_bytes(b"old")
            args = ["build_android_natives", "--download"]
            with (mock.patch.object(sys, "argv", args),
                  mock.patch.object(ban, "JNI_LIBS_DIR", jni.parent),
                  mock.patch.object(ban, "ANDROID_CORES_DIR", root / "cache"),
                  mock.patch.object(ban, "build_android_singbox", side_effect=fake_build) as wrapper,
                  mock.patch.object(ban, "download_xray", side_effect=fake_build) as xray,
                  mock.patch.object(ban, "download_hevtun", side_effect=fake_build) as hev):
                ban.main()
                ban.main()
                self.assertEqual(wrapper.call_count, 2)
                self.assertEqual(xray.call_count, 1)
                self.assertEqual(hev.call_count, 1)
                self.assertEqual((jni / "libsingbox.so").read_bytes(), b"\x7fELF" + ban.DEFAULT_SINGBOX_VERSION.encode())
                args.extend(["--xray-version", "fixture"])
                ban.main()
                self.assertEqual((jni / "libxray.so").read_bytes(), b"\x7fELFfixture")
                self.assertEqual(xray.call_count, 2)
                self.assertEqual(hev.call_count, 1)
                args[1] = "--force-download"
                ban.main()
                self.assertEqual(xray.call_count, 3)
                self.assertEqual(hev.call_count, 2)
                xray.side_effect = lambda abi, version, dest, **kwargs: dest.write_bytes(b"bad")
                with self.assertRaisesRegex(RuntimeError, "ELF"):
                    ban.main()
                self.assertEqual((root / "cache/arm64-v8a/xray-fixture").read_bytes(), b"\x7fELFfixture")

    def test_extract_hevtun_from_aar(self) -> None:
        buf = io.BytesIO()
        elf_payload = b"\x7fELF" + b"\x00" * 64
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("jni/arm64-v8a/libhev-socks5-tunnel.so", elf_payload)
            zf.writestr("jni/x86_64/libhev-socks5-tunnel.so", elf_payload + b"\x01")

        with tempfile.TemporaryDirectory() as tmp:
            dest_arm64 = Path(tmp) / "arm64" / "libhev-socks5-tunnel.so"
            ban.extract_hevtun_from_aar(buf.getvalue(), "arm64-v8a", dest_arm64)
            self.assertTrue(dest_arm64.is_file())
            self.assertEqual(dest_arm64.read_bytes(), elf_payload)

            dest_x64 = Path(tmp) / "x64" / "libhev-socks5-tunnel.so"
            ban.extract_hevtun_from_aar(buf.getvalue(), "x86_64", dest_x64)
            self.assertEqual(dest_x64.read_bytes(), elf_payload + b"\x01")

    def test_extract_hevtun_rejects_missing_abi(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("jni/armeabi-v7a/libhev-socks5-tunnel.so", b"\x7fELF" + b"\x00" * 16)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                ban.extract_hevtun_from_aar(buf.getvalue(), "arm64-v8a", Path(tmp) / "out.so")

    def test_fetch_github_asset_sha256_sends_bearer_token(self) -> None:
        digest = "a" * 64
        body = json.dumps({"assets": [{"name": "foo.aar", "digest": f"sha256:{digest}"}]}).encode()

        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        for mod in (ban, sdc):
            seen_headers = {}

            def fake_urlopen(req, timeout=60):
                seen_headers.update(dict(req.header_items()))
                return FakeResp(body)

            with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghs_test_token"}, clear=False):
                with mock.patch.object(mod.urllib.request, "urlopen", side_effect=fake_urlopen):
                    got = mod.fetch_github_asset_sha256("owner/repo", "v1.0.0", "foo.aar")
            self.assertEqual(got, digest)
            self.assertEqual(seen_headers.get("Authorization"), "Bearer ghs_test_token")


if __name__ == "__main__":
    unittest.main()
