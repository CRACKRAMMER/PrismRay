# SPDX-License-Identifier: MPL-2.0
"""Layer 2 E2E: Real sing-box data-plane timeout failover, strategy group refresh, and Kill Switch recovery."""

from __future__ import annotations

import json
import time
import unittest

from harness import (
    DOWNLOAD_DOMAIN,
    MockProxyNode,
    PrismRayStack,
    RangeDownloadServer,
    socks5_http_get,
    wait_until,
)


class DataPlaneFailoverE2ETests(unittest.TestCase):
    def test_urltest_blackhole_timeout_auto_refreshes_and_persists_minus_one(self) -> None:
        origin = RangeDownloadServer("failover-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                node_a = MockProxyNode("n-auto-a", pki=stack.pki, host_map=host_map, tls_proxy=True)
                node_b = MockProxyNode("n-auto-b", pki=stack.pki, host_map=host_map, tls_proxy=True)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (node_a, node_b):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-auto",
                            "name": "AutoURLTest",
                            "strategy": "urltest",
                            "interval": "5m",
                            "tolerance_ms": 50,
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-auto")

                    # Initial warm request succeeds
                    code, _, body = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code, 200, body)

                    def current_live() -> str:
                        s_code, s_body = stack.api("GET", "/process/status")
                        if s_code != 200:
                            return ""
                        return (s_body.get("live_group_nodes") or {}).get("g-auto", "")

                    active_id = wait_until(current_live, timeout=8.0)
                    self.assertIn(active_id, (node_a.node_id, node_b.node_id))
                    active_node = node_a if active_id == node_a.node_id else node_b
                    backup_node = node_b if active_id == node_a.node_id else node_a

                    # Blackhole the currently selected node — DO NOT call any manual /probe API!
                    active_node.set_mode("blackhole")
                    backup_node.reset_stats()

                    # Trigger real user traffic that hits timeout on the blackholed node
                    try:
                        socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=5.0)
                    except Exception:
                        pass

                    # Strategy group must auto-evict stale URLTest history and switch to backup_node
                    switched = wait_until(lambda: current_live() == backup_node.node_id, timeout=12.0, interval=0.3)
                    self.assertTrue(
                        switched,
                        f"Expected g-auto to auto-switch from {active_node.node_id} to {backup_node.node_id}, "
                        f"live={current_live()}\n{stack.dump_diagnostics()}",
                    )

                    # Subsequent real traffic must succeed through backup_node
                    code, _, body = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code, 200, body)
                    self.assertGreaterEqual(
                        backup_node.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                    )

                    # Timed-out node's latency must be persisted as -1 once the fast eviction probe completes
                    def active_marked_dead() -> bool:
                        st_n, nodes_now = stack.api("GET", "/nodes")
                        if st_n != 200:
                            return False
                        lat_map = {n["id"]: n.get("latency", 0) for n in nodes_now}
                        return lat_map.get(active_node.node_id) == -1 and lat_map.get(backup_node.node_id, 0) > 0

                    self.assertTrue(
                        wait_until(active_marked_dead, timeout=6.0, interval=0.25),
                        f"Expected timed-out node {active_node.node_id} latency=-1 and backup >0, "
                        f"got {stack.api('GET', '/nodes')[1]}",
                    )
                finally:
                    node_a.close()
                    node_b.close()
        finally:
            origin.close()

    def test_failover_unavailable_only_no_u16_thrash_and_auto_switches(self) -> None:
        origin = RangeDownloadServer("failover-uonly", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                node_a = MockProxyNode("n-fo-a", pki=stack.pki, host_map=host_map, delay_ms=60, tls_proxy=True)
                node_b = MockProxyNode("n-fo-b", pki=stack.pki, host_map=host_map, delay_ms=5, tls_proxy=True)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (node_a, node_b):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-fo",
                            "name": "FailoverUOnly",
                            "strategy": "failover",
                            "failover_trigger": "unavailable_only",
                            "interval": "5m",
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-fo")

                    # Verify compiled tolerance is safely capped (<= 30000, avoiding u16 wraparound)
                    st_cfg, cfg_resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg, 200, cfg_resp)
                    compiled_cfg = json.loads(cfg_resp["config"])
                    auto_ob = next(o for o in compiled_cfg["outbounds"] if o.get("tag") == "prismray-auto-g-fo")
                    self.assertLessEqual(auto_ob["tolerance"], 30000)
                    self.assertIs(auto_ob["interrupt_exist_connections"], False)

                    # Warm request & probe
                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)

                    def current_live() -> str:
                        s_code, s_body = stack.api("GET", "/process/status")
                        return (s_body.get("live_group_nodes") or {}).get("g-fo", "") if s_code == 200 else ""

                    active_id = wait_until(current_live, timeout=8.0)
                    self.assertIn(active_id, (node_a.node_id, node_b.node_id))
                    active_node = node_a if active_id == node_a.node_id else node_b
                    backup_node = node_b if active_id == node_a.node_id else node_a

                    # Blackhole active node and send traffic; must auto-switch to backup_node
                    active_node.set_mode("blackhole")
                    try:
                        socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=5.0)
                    except Exception:
                        pass

                    switched = wait_until(lambda: current_live() == backup_node.node_id, timeout=12.0, interval=0.3)
                    self.assertTrue(switched, f"Expected g-fo auto-switch to {backup_node.node_id}, live={current_live()}")

                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)
                finally:
                    node_a.close()
                    node_b.close()
        finally:
            origin.close()

    def test_selector_auto_failover_and_restart_consistency(self) -> None:
        origin = RangeDownloadServer("selector-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                node_a = MockProxyNode("n-sel-a", pki=stack.pki, host_map=host_map, tls_proxy=True)
                node_b = MockProxyNode("n-sel-b", pki=stack.pki, host_map=host_map, tls_proxy=True)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (node_a, node_b):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-sel",
                            "name": "SelectorFO",
                            "strategy": "selector",
                            "selected_node_id": node_a.node_id,
                            "auto_failover": True,
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-sel")

                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)
                    self.assertGreaterEqual(node_a.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1)

                    # Blackhole selected node-a and send traffic
                    node_a.set_mode("blackhole")
                    node_b.reset_stats()
                    try:
                        socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=5.0)
                    except Exception:
                        pass

                    def selected_is_b() -> bool:
                        s_code, groups = stack.api("GET", "/groups")
                        if s_code != 200:
                            return False
                        for g in groups:
                            if g["id"] == "g-sel":
                                return g.get("selected_node_id") == node_b.node_id
                        return False

                    self.assertTrue(
                        wait_until(selected_is_b, timeout=15.0, interval=0.3),
                        f"Expected selector g-sel to auto-failover to {node_b.node_id}\n{stack.dump_diagnostics()}",
                    )
                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)
                    self.assertGreaterEqual(node_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1)

                    # Restart runtime and verify cache.db does NOT resurrect dead node-a
                    stack.stop_runtime()
                    stack.start_group("g-sel")
                    node_b.reset_stats()
                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)
                    self.assertGreaterEqual(node_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1)
                finally:
                    node_a.close()
                    node_b.close()
        finally:
            origin.close()

    def test_kill_switch_blocks_on_total_outage_and_recovers(self) -> None:
        origin = RangeDownloadServer("ks-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                node_a = MockProxyNode("n-ks-a", pki=stack.pki, host_map=host_map, tls_proxy=True)
                node_b = MockProxyNode("n-ks-b", pki=stack.pki, host_map=host_map, tls_proxy=True)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2, outage_policy="kill_switch")
                    for n in (node_a, node_b):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)
                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-ks",
                            "name": "KillSwitchGrp",
                            "strategy": "urltest",
                            "interval": "5m",
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-ks")

                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0)
                    self.assertEqual(code, 200)

                    # Take down BOTH nodes -> traffic must fail (no direct leak)
                    node_a.set_mode("reset")
                    node_b.set_mode("reset")
                    for _ in range(3):
                        with self.assertRaises(Exception):
                            socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=4.0)
                        time.sleep(0.3)

                    # Restore node_b and verify recovery via probe restores connectivity cleanly
                    node_b.set_mode("healthy")
                    st_p, probe_resp = stack.api(
                        "POST",
                        "/nodes/probe",
                        {"node_ids": [node_b.node_id], "mode": "urltest"},
                        timeout=15.0,
                    )
                    self.assertEqual(st_p, 200, probe_resp)
                    st_gp, _ = stack.api("POST", "/groups/g-ks/probe", {"mode": "urltest"}, timeout=15.0)
                    self.assertEqual(st_gp, 200)

                    def traffic_restored() -> bool:
                        try:
                            c, _, _ = socks5_http_get(
                                stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=6.0
                            )
                            return c == 200
                        except Exception:
                            return False

                    self.assertTrue(
                        wait_until(traffic_restored, timeout=10.0, interval=0.4),
                        f"Expected traffic recovery after node_b came back healthy\n{stack.dump_diagnostics()}",
                    )
                finally:
                    node_a.close()
                    node_b.close()
        finally:
            origin.close()


if __name__ == "__main__":
    unittest.main()
