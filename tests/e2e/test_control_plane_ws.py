# SPDX-License-Identifier: MPL-2.0
"""Layer 1 E2E: Control plane auth/logout lock, backup merge port conflicts, capabilities, and routing simulation."""

from __future__ import annotations

import concurrent.futures
import unittest

from harness import (
    DOWNLOAD_DOMAIN,
    MockProxyNode,
    PrismRayStack,
    RangeDownloadServer,
    socks5_http_get,
    wait_until,
)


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

    def test_r5_auth_session_policy_and_password_lock_lifecycle_across_restarts(self) -> None:
        with PrismRayStack(with_pki=False) as stack:
            pw = "r5-e2e-strong-password-123"
            st, body = stack.api(
                "POST",
                "/nodes",
                {
                    "id": "n-r5-sentinel",
                    "name": "R5Sentinel",
                    "protocol": "socks",
                    "address": "198.51.100.55",
                    "port": 1080,
                },
            )
            self.assertEqual(st, 200, body)

            # Enable password lock and sign in.
            st, body = stack.api("POST", "/auth/password-lock", {"enabled": True, "password": pw})
            self.assertEqual(st, 200, body)
            st, body = stack.api("POST", "/auth/login", {"password": pw})
            self.assertEqual(st, 200, body)
            self.assertTrue(body.get("unlocked"))

            # Concurrent session-policy updates + status reads must serialize cleanly without 5xx.
            def mutate_policy(idx: int) -> tuple[int, object]:
                mins = 5 if idx % 2 == 0 else 15
                auto_start = idx % 2 == 1
                return stack.api(
                    "PUT",
                    "/security/session-policy",
                    {
                        "idle_lock_minutes": mins,
                        "auto_start_proxy_when_locked": auto_start,
                        "current_password": pw,
                    },
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(mutate_policy, i) for i in range(12)]
                status_futs = [pool.submit(stack.api, "GET", "/auth/status") for _ in range(6)]
                for f in futs:
                    code, resp = f.result()
                    self.assertEqual(code, 200, f"Concurrent policy update failed: {code} {resp}")
                for f in status_futs:
                    code, resp = f.result()
                    self.assertEqual(code, 200, f"Concurrent auth/status failed: {code} {resp}")

            # Set known final policy, then reject an invalid idle_lock_minutes without mutating state.
            st, pol_ok = stack.api(
                "PUT",
                "/security/session-policy",
                {
                    "idle_lock_minutes": 15,
                    "auto_start_proxy_when_locked": True,
                    "current_password": pw,
                },
            )
            self.assertEqual(st, 200, pol_ok)
            self.assertEqual(pol_ok.get("idle_lock_minutes"), 15)
            self.assertIs(pol_ok.get("auto_start_proxy_when_locked"), True)

            st_bad, bad_body = stack.api(
                "PUT",
                "/security/session-policy",
                {"idle_lock_minutes": 17, "current_password": pw},
            )
            self.assertEqual(st_bad, 400, f"Expected 400 for unsupported idle_lock_minutes=17: {bad_body}")

            # Full server restart: vault MUST start locked fail-closed, and policy MUST survive on disk.
            stack.restart_server()
            st_a, auth_st = stack.api("GET", "/auth/status")
            self.assertEqual(st_a, 200, auth_st)
            self.assertIs(auth_st.get("password_lock_enabled"), True)
            self.assertIs(auth_st.get("unlocked"), False)

            st_locked, locked_body = stack.api("DELETE", "/nodes/n-r5-sentinel")
            self.assertIn(
                st_locked,
                (401, 423),
                f"Locked vault after restart must fail closed, got {st_locked}: {locked_body}",
            )

            # Unlock with password -> persisted policy and encrypted node must be intact.
            st_l, login_body = stack.api("POST", "/auth/login", {"password": pw})
            self.assertEqual(st_l, 200, login_body)
            self.assertTrue(login_body.get("unlocked"))

            st_pol, pol_after = stack.api("GET", "/security/session-policy")
            self.assertEqual(st_pol, 200, pol_after)
            self.assertEqual(pol_after.get("idle_lock_minutes"), 15)
            self.assertIs(pol_after.get("auto_start_proxy_when_locked"), True)

            st_n, nodes_after = stack.api("GET", "/nodes")
            self.assertEqual(st_n, 200)
            self.assertEqual([n["id"] for n in nodes_after], ["n-r5-sentinel"])

            # Disable password lock and restart again -> must boot passwordless and unlocked.
            st_dis, dis_body = stack.api(
                "POST", "/auth/password-lock", {"enabled": False, "password": pw}
            )
            self.assertEqual(st_dis, 200, dis_body)
            stack.restart_server()

            st_a2, auth_st2 = stack.api("GET", "/auth/status")
            self.assertEqual(st_a2, 200, auth_st2)
            self.assertIs(auth_st2.get("password_lock_enabled"), False)
            self.assertIs(auth_st2.get("unlocked"), True)
            st_n2, nodes_after2 = stack.api("GET", "/nodes")
            self.assertEqual(st_n2, 200, nodes_after2)
            self.assertEqual([n["id"] for n in nodes_after2], ["n-r5-sentinel"])

    def test_r6_routing_mode_sync_and_clash_selector_drift_reconciliation(self) -> None:
        origin = RangeDownloadServer("r6-drift-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n1 = MockProxyNode("r6-n1", pki=stack.pki, host_map=host_map)
                n2 = MockProxyNode("r6-n2", pki=stack.pki, host_map=host_map)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2, routing_mode="rule")
                    for n in (n1, n2):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, g = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-r6",
                            "name": "R6DriftSelector",
                            "strategy": "selector",
                            "selected_node_id": n1.node_id,
                            "node_ids": [n1.node_id, n2.node_id],
                        },
                    )
                    self.assertEqual(st, 200, g)
                    stack.start_group("g-r6")

                    def clash_mode() -> str:
                        c, doc = stack.clash_api_get("/configs")
                        return str(doc.get("mode", "")).lower() if c == 200 and isinstance(doc, dict) else ""

                    def clash_sel() -> str:
                        c, doc = stack.clash_api_get("/proxies/group-g-r6")
                        return str(doc.get("now", "")) if c == 200 and isinstance(doc, dict) else ""

                    self.assertTrue(
                        wait_until(lambda: clash_mode() == "rule" and clash_sel() == f"node-{n1.node_id}", timeout=8.0),
                        f"Initial mode/selector mismatch: mode={clash_mode()} sel={clash_sel()}",
                    )

                    # Live PUT /routing mode changes must synchronize Clash API /configs immediately.
                    for target_mode in ("global", "direct", "rule"):
                        stack.configure_e2e_defaults(connect_timeout_seconds=2, routing_mode=target_mode)
                        self.assertTrue(
                            wait_until(lambda m=target_mode: clash_mode() == m, timeout=8.0, interval=0.15),
                            f"Expected Clash mode to sync to {target_mode}, got {clash_mode()}",
                        )

                    # Inject external Clash API drift behind prismray-server's back (and into sing-box cache.db).
                    c_p, p_resp = stack.clash_api_request(
                        "PUT", "/proxies/group-g-r6", {"name": f"node-{n2.node_id}"}
                    )
                    self.assertIn(c_p, (200, 204), p_resp)
                    c_m, m_resp = stack.clash_api_request("PATCH", "/configs", {"mode": "global"})
                    self.assertIn(c_m, (200, 204), m_resp)
                    self.assertEqual(clash_sel(), f"node-{n2.node_id}")
                    self.assertEqual(clash_mode(), "global")

                    # Restart runtime: prismray-server must strictly override stale cache.db drift
                    # back to authoritative mode="rule" and selected_node_id=n1.
                    stack.stop_runtime()
                    stack.start_group("g-r6")
                    self.assertTrue(
                        wait_until(
                            lambda: clash_mode() == "rule" and clash_sel() == f"node-{n1.node_id}",
                            timeout=10.0,
                            interval=0.2,
                        ),
                        f"Expected startup reconciliation to clear cache.db drift: "
                        f"mode={clash_mode()} sel={clash_sel()}\n{stack.dump_diagnostics()}",
                    )

                    # Real data-plane verification: traffic routes 100% through n1, 0 through drifted n2.
                    n1.reset_stats()
                    n2.reset_stats()
                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)
                    self.assertEqual(n1.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1)
                    self.assertEqual(n2.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 0)
                finally:
                    n1.close()
                    n2.close()
        finally:
            origin.close()


if __name__ == "__main__":
    unittest.main()
