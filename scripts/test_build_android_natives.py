# SPDX-License-Identifier: MPL-2.0
import io
import json
import os
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

import build_android_natives as ban
import stage_desktop_cores as sdc


class BuildAndroidNativesTests(unittest.TestCase):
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
