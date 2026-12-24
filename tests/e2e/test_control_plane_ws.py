# SPDX-License-Identifier: MPL-2.0
"""Layer 1 E2E: Control plane auth/logout lock, backup merge port conflicts, capabilities, and routing simulation."""

from __future__ import annotations

import unittest

from harness import PrismRayStack


class ControlPlaneE2ETests(unittest.TestCase):
    def test_capabilities_report_native_load_balance(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            st, status = stack.api("GET", "/process/status")
            self.assertEqual(st, 200, status)
            caps = status.get("capabilities") or {}
            self.assertTrue(
                caps.get("native_load_balance"),
                f"Expected unified sing-box to report native_load_balance=true, got {caps}",
            )

    def test_desktop_password_lock_logout_locks_even_with_cookie_and_bearer(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            st, body = stack.api(
                "POST", "/auth/password-lock", {"enabled": True, "password": "e2e-lock-password-123"}
            )
            self.assertEqual(st, 200, body)

            # Login with password (sets prismray_session cookie on stack's cookie jar)
            st, body = stack.api("POST", "/auth/login", {"password": "e2e-lock-password-123"})
            self.assertEqual(st, 200, body)
            self.assertTrue(body.get("unlocked"))

            # Logout while sending BOTH Bearer token and session cookie must still lock the vault
            st, body = stack.api("POST", "/auth/logout", {})
            self.assertIn(st, (200, 204), body)

            st, auth_st = stack.api("GET", "/auth/status")
            self.assertEqual(st, 200, auth_st)
            self.assertFalse(
                auth_st.get("unlocked"),
                f"Vault must be locked after logout even when session cookie was present: {auth_st}",
            )

            # Re-login succeeds
            st, body = stack.api("POST", "/auth/login", {"password": "e2e-lock-password-123"})
            self.assertEqual(st, 200, body)
            self.assertTrue(body.get("unlocked"))

    def test_backup_merge_rejects_duplicate_and_core_port_conflicts(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            # Create a listener on an arbitrary high port
            st, created = stack.api(
                "POST",
                "/listeners",
                {
                    "id": "lis-existing",
                    "name": "Existing",
                    "protocol": "mixed",
                    "address": "127.0.0.1",
                    "port": 24081,
                    "enabled": True,
                    "node_ids": [],
                },
            )
            self.assertEqual(st, 200, created)

            # Export encrypted backup, then try merging a backup colliding with existing listener port
            st, exported = stack.api("POST", "/backup/export", {"passphrase": "backup-passphrase-123"})
            self.assertEqual(st, 200, exported)

            # Verify merging another listener with colliding core mixed_port fails with 400
            st_cfg, settings = stack.api("GET", "/settings")
            self.assertEqual(st_cfg, 200)
            mixed_port = settings["sing_box"]["mixed_port"]

            # Create a second isolated stack to build a backup containing a conflicting listener
            with PrismRayStack(with_pki=False) as stack2:
                st2, _ = stack2.api(
                    "POST",
                    "/listeners",
                    {
                        "id": "lis-conflict",
                        "name": "Conflict",
                        "protocol": "mixed",
                        "address": "127.0.0.1",
                        "port": 24081,
                        "enabled": True,
                        "node_ids": [],
                    },
                )
                self.assertEqual(st2, 200)
                st2, exp2 = stack2.api("POST", "/backup/export", {"passphrase": "merge-passphrase-123"})
                self.assertEqual(st2, 200, exp2)

            st_merge, err_body = stack.api(
                "POST",
                "/backup?mode=merge",
                exp2,
                extra_headers={"X-Backup-Passphrase": "merge-passphrase-123"},
            )
            self.assertEqual(
                st_merge,
                400,
                f"Expected 400 on duplicate listener (addr, port) merge, got {st_merge}: {err_body}",
            )

            # Also verify conflict with core mixed_port is rejected
            with PrismRayStack(with_pki=False) as stack3:
                st3, _ = stack3.api(
                    "POST",
                    "/listeners",
                    {
                        "id": "lis-mixed-hit",
                        "name": "HitMixed",
                        "protocol": "mixed",
                        "address": "127.0.0.1",
                        "port": mixed_port,
                        "enabled": True,
                        "node_ids": [],
                    },
                )
                self.assertEqual(st3, 200)
                st3, exp3 = stack3.api("POST", "/backup/export", {"passphrase": "merge-passphrase-123"})
                self.assertEqual(st3, 200, exp3)

            st_merge2, err_body2 = stack.api(
                "POST",
                "/backup?mode=merge",
                exp3,
                extra_headers={"X-Backup-Passphrase": "merge-passphrase-123"},
            )
            self.assertEqual(
                st_merge2,
                400,
                f"Expected 400 on core mixed_port merge collision, got {st_merge2}: {err_body2}",
            )

    def test_routing_simulation_covers_lb_affinity_and_native_lb(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            for nid in ("n1", "n2"):
                st, _ = stack.api(
                    "POST",
                    "/nodes",
                    {
                        "id": nid,
                        "name": nid,
                        "protocol": "socks",
                        "address": "127.0.0.1",
                        "port": 1080,
                    },
                )
                self.assertEqual(st, 200)

            st, g_hash = stack.api(
                "POST",
                "/groups",
                {
                    "id": "g-hash",
                    "name": "HashLB",
                    "strategy": "loadbalance",
                    "load_balance_mode": "domain_hash",
                    "load_balance_shards": 2,
                    "node_ids": ["n1", "n2"],
                },
            )
            self.assertEqual(st, 200, g_hash)

            st, g_rand = stack.api(
                "POST",
                "/groups",
                {
                    "id": "g-rand",
                    "name": "RandLB",
                    "strategy": "loadbalance",
                    "load_balance_mode": "random",
                    "node_ids": ["n1", "n2"],
                },
            )
            self.assertEqual(st, 200, g_rand)

            st, _ = stack.api(
                "PUT",
                "/routing",
                {
                    "mode": "rule",
                    "rule_strategy": "whitelist",
                    "bypass_lan": True,
                    "bypass_cn": False,
                    "block_ads": False,
                    "custom_rules_enabled": True,
                    "custom_rules": [
                        {
                            "id": "r-hash",
                            "name": "ToHash",
                            "enabled": True,
                            "domain_suffix": ["google.com"],
                            "outbound": "g-hash",
                        },
                        {
                            "id": "r-rand",
                            "name": "ToRand",
                            "enabled": True,
                            "domain_suffix": ["download.prismray.test"],
                            "outbound": "g-rand",
                        },
                    ],
                },
            )
            self.assertEqual(st, 200)

            st, sim_aff = stack.api("POST", "/routing/simulate", {"domain": "www.google.com"})
            self.assertEqual(st, 200, sim_aff)
            self.assertIn("affinity", sim_aff.get("matched_rule", ""))

            st, sim_rand = stack.api("POST", "/routing/simulate", {"domain": "download.prismray.test"})
            self.assertEqual(st, 200, sim_rand)
            self.assertIn("load-balance (random", sim_rand.get("matched_rule", ""))


if __name__ == "__main__":
    unittest.main()
