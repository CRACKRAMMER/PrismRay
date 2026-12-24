# SPDX-License-Identifier: MPL-2.0
"""Layer 3 E2E: Black-box security regressions (subscription isolation, YAML bomb, UTF-8 URI, SSRF, 423 lock)."""

from __future__ import annotations

import base64
import unittest

from harness import PrismRayStack


class SecurityRegressionsE2ETests(unittest.TestCase):
    def test_delete_subscription_reserved_ids_never_delete_manual_nodes(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            # Create a manual node whose ID starts with "node-"
            st, created = stack.api(
                "POST",
                "/nodes",
                {
                    "id": "node-manual-1",
                    "name": "ManualNode",
                    "protocol": "socks",
                    "address": "198.51.100.10",
                    "port": 1080,
                },
            )
            self.assertEqual(st, 200, created)

            # Reserved subscription IDs must be rejected on creation
            for bad_id in ("node", "sub", "node-evil"):
                st_post, body = stack.api(
                    "POST",
                    "/subscriptions",
                    {"id": bad_id, "name": "BadSub", "url": "https://example.invalid/sub"},
                )
                self.assertEqual(st_post, 400, f"Expected 400 for reserved sub id {bad_id}: {body}")

            # DELETE /subscriptions/node and /subscriptions/sub must 404 and leave manual nodes untouched
            for probe_id in ("node", "sub"):
                st_del, _ = stack.api("DELETE", f"/subscriptions/{probe_id}")
                self.assertEqual(st_del, 404)

            st_nodes, nodes = stack.api("GET", "/nodes")
            self.assertEqual(st_nodes, 200)
            self.assertEqual([n["id"] for n in nodes], ["node-manual-1"])

    def test_yaml_anchor_bomb_rejected_without_oom(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            # Classic billion-laughs-style YAML anchor expansion bomb (with hyphens in anchor names)
            bomb = "\n".join(
                [
                    "proxies:",
                    "  - &a-0 [x, x, x, x, x, x, x, x, x, x]",
                    "  - &a-1 [*a-0, *a-0, *a-0, *a-0, *a-0, *a-0, *a-0, *a-0, *a-0, *a-0]",
                    "  - &a-2 [*a-1, *a-1, *a-1, *a-1, *a-1, *a-1, *a-1, *a-1, *a-1, *a-1]",
                    "  - &a-3 [*a-2, *a-2, *a-2, *a-2, *a-2, *a-2, *a-2, *a-2, *a-2, *a-2]",
                    "  - &a-4 [*a-3, *a-3, *a-3, *a-3, *a-3, *a-3, *a-3, *a-3, *a-3, *a-3]",
                    "  - &a-5 [*a-4, *a-4, *a-4, *a-4, *a-4, *a-4, *a-4, *a-4, *a-4, *a-4]",
                ]
            )
            st, body = stack.api("POST", "/subscription/import", {"content": bomb}, timeout=10.0)
            self.assertGreaterEqual(st, 400, f"YAML bomb must be rejected with 4xx, got {st}: {body}")
            self.assertLess(st, 500, f"YAML bomb caused 5xx: {st}: {body}")

            # Server must still be completely alive and responsive
            st_ok, _ = stack.api("GET", "/auth/status")
            self.assertEqual(st_ok, 200)

    def test_shadowsocks_percent_utf8_fragment_imports_cleanly(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:test-pass").decode().rstrip("=")
            uri = f"ss://{userinfo}@198.51.100.20:8388#香港-50%倍率"
            st, body = stack.api("POST", "/subscription/import", {"content": uri})
            self.assertEqual(st, 200, body)
            self.assertEqual(body.get("imported"), 1)
            st_nodes, nodes = stack.api("GET", "/nodes")
            self.assertEqual(st_nodes, 200)
            self.assertEqual(len(nodes), 1)
            self.assertIn("50%", nodes[0]["name"])

    def test_ssrf_blocks_localhost_localdomain_and_imds(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            for blocked_url in (
                "http://localhost.localdomain/sub",
                "http://169.254.169.254/latest/meta-data/",
                "http://127.0.0.1:8080/sub",
            ):
                st, body = stack.api("POST", "/subscription/import", {"url": blocked_url}, timeout=10.0)
                self.assertIn(
                    st,
                    (400, 403, 502),
                    f"SSRF target {blocked_url} unexpectedly returned {st}: {body}",
                )
                self.assertNotEqual(st, 200)

    def test_locked_storage_rejects_mutations_with_423(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            st, _ = stack.api(
                "POST",
                "/nodes",
                {
                    "id": "n-locked",
                    "name": "LockedNode",
                    "protocol": "socks",
                    "address": "198.51.100.30",
                    "port": 1080,
                },
            )
            self.assertEqual(st, 200)
            st, _ = stack.api(
                "POST",
                "/groups",
                {
                    "id": "g-locked",
                    "name": "LockedGroup",
                    "strategy": "selector",
                    "node_ids": ["n-locked"],
                },
            )
            self.assertEqual(st, 200)

            st, _ = stack.api(
                "POST", "/auth/password-lock", {"enabled": True, "password": "vault-password-123"}
            )
            self.assertEqual(st, 200)
            st, _ = stack.api("POST", "/auth/logout", {})
            self.assertIn(st, (200, 204))

            for method, path, payload in (
                ("DELETE", "/nodes/n-locked", None),
                ("DELETE", "/groups/g-locked", None),
                ("DELETE", "/subscriptions/sub-nonexistent", None),
                ("POST", "/restore", {"version": 4, "nodes": [], "listeners": []}),
            ):
                st_req, body = stack.api(method, path, payload)
                self.assertIn(
                    st_req,
                    (401, 423),
                    f"Expected 401/423 fail-closed rejection for {method} {path} while locked, got {st_req}: {body}",
                )

            # Re-login and confirm both node and group survived untouched
            st, _ = stack.api("POST", "/auth/login", {"password": "vault-password-123"})
            self.assertEqual(st, 200)
            st_n, nodes = stack.api("GET", "/nodes")
            self.assertEqual(st_n, 200)
            self.assertEqual([n["id"] for n in nodes], ["n-locked"])
            st_g, groups = stack.api("GET", "/groups")
            self.assertEqual(st_g, 200)
            self.assertEqual([g["id"] for g in groups], ["g-locked"])


if __name__ == "__main__":
    unittest.main()
