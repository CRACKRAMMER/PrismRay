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
    Socks5KeepAliveClient,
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
                    stack.isolate_rule_sync()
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

                    # The initial URLTest pass may change the selected node
                    # before the process status cache catches up.
                    self.assertTrue(wait_until(
                        lambda: all(n.snapshot_stats()["probe_completed"] > 0 for n in (node_a, node_b)),
                        timeout=8.0,
                    ))
                    code, _, body = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code, 200, body)
                    used = [
                        n for n in (node_a, node_b)
                        if n.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0) > 0
                    ]
                    self.assertEqual(len(used), 1)
                    active_node = used[0]
                    backup_node = node_b if active_node is node_a else node_a

                    def current_live() -> str:
                        s_code, s_body = stack.api("GET", "/process/status")
                        if s_code != 200:
                            return ""
                        return (s_body.get("live_group_nodes") or {}).get("g-auto", "")

                    self.assertTrue(wait_until(lambda: current_live() == active_node.node_id, timeout=8.0))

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

    def test_urltest_winner_shift_preserves_inflight_keepalive_connection(self) -> None:
        origin = RangeDownloadServer("keepalive-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                node_a = MockProxyNode("n-ka-a", pki=stack.pki, host_map=host_map, delay_ms=0)
                node_b = MockProxyNode("n-ka-b", pki=stack.pki, host_map=host_map, delay_ms=260)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (node_a, node_b):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-ka",
                            "name": "KeepAliveURLTest",
                            "strategy": "urltest",
                            "interval": "5m",
                            "tolerance_ms": 50,
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    st, sel_grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-ka-sel",
                            "name": "KeepAliveSelector",
                            "strategy": "selector",
                            "selected_node_id": node_a.node_id,
                            "node_ids": [node_a.node_id, node_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, sel_grp)
                    stack.start_group("g-ka")

                    # Compiled auto-switching group must NOT interrupt existing connections;
                    # manual selector groups MUST keep interrupt_exist_connections=True.
                    st_cfg, cfg_resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg, 200, cfg_resp)
                    compiled = json.loads(cfg_resp["config"])
                    auto_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "prismray-auto-g-ka")
                    outer_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "group-g-ka")
                    sel_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "group-g-ka-sel")
                    self.assertIs(auto_ob["interrupt_exist_connections"], False)
                    self.assertIs(outer_ob["interrupt_exist_connections"], True)
                    self.assertIs(sel_ob["interrupt_exist_connections"], True)

                    def current_live() -> str:
                        s_code, s_body = stack.api("GET", "/process/status")
                        return (s_body.get("live_group_nodes") or {}).get("g-ka", "") if s_code == 200 else ""

                    # Probe to ensure node_a (0ms) wins over node_b (260ms).
                    st_pr, pr_resp = stack.api("POST", "/groups/g-ka/probe", {"mode": "urltest"}, timeout=15.0)
                    self.assertEqual(st_pr, 200, pr_resp)
                    self.assertTrue(
                        wait_until(lambda: current_live() == node_a.node_id, timeout=8.0, interval=0.2),
                        f"Expected g-ka to pick fast node_a initially, live={current_live()}",
                    )

                    # Open ONE persistent keep-alive connection routed via node_a.
                    with Socks5KeepAliveClient(stack.mixed_port, DOWNLOAD_DOMAIN, 80, timeout=8.0) as ka:
                        code1, _, body1 = ka.get("/keepalive")
                        self.assertEqual(code1, 200)
                        seq1 = json.loads(body1)["seq"]
                        self.assertGreaterEqual(
                            node_a.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                        )

                        # Flip latencies so node_b becomes clearly faster and trigger a group probe.
                        node_a.set_mode("healthy", delay_ms=340)
                        node_b.set_mode("healthy", delay_ms=0)
                        node_b.reset_stats()
                        st_pr2, pr_resp2 = stack.api(
                            "POST", "/groups/g-ka/probe", {"mode": "urltest"}, timeout=15.0
                        )
                        self.assertEqual(st_pr2, 200, pr_resp2)
                        self.assertTrue(
                            wait_until(lambda: current_live() == node_b.node_id, timeout=10.0, interval=0.2),
                            f"Expected g-ka to shift winner to faster node_b, live={current_live()}\n"
                            f"{stack.dump_diagnostics()}",
                        )

                        # Brand-new connection routes through the new winner (node_b).
                        code_new, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code_new, 200)
                        self.assertGreaterEqual(
                            node_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                        )

                        # Existing keep-alive socket MUST survive the urltest winner shift unbroken!
                        code2, _, body2 = ka.get("/keepalive")
                        code3, _, body3 = ka.get("/keepalive")
                        self.assertEqual(code2, 200)
                        self.assertEqual(code3, 200)
                        self.assertGreater(json.loads(body2)["seq"], seq1)
                        self.assertGreater(json.loads(body3)["seq"], json.loads(body2)["seq"])

                    # Contrast check: manual selector switch MUST interrupt existing connections.
                    node_a.set_mode("healthy", delay_ms=0)
                    node_b.set_mode("healthy", delay_ms=0)
                    stack.start_group("g-ka-sel")
                    with Socks5KeepAliveClient(stack.mixed_port, DOWNLOAD_DOMAIN, 80, timeout=6.0) as ka_sel:
                        code_s1, _, _ = ka_sel.get("/keepalive")
                        self.assertEqual(code_s1, 200)

                        st_sw, sw_body = stack.api(
                            "PUT", "/groups/g-ka-sel/select", {"node_id": node_b.node_id}, timeout=10.0
                        )
                        self.assertEqual(st_sw, 200, sw_body)
                        self.assertTrue(
                            wait_until(
                                lambda: (stack.clash_api_get("/proxies/group-g-ka-sel")[1] or {}).get("now")
                                == f"node-{node_b.node_id}",
                                timeout=6.0,
                                interval=0.15,
                            )
                        )
                        time.sleep(0.25)
                        with self.assertRaises((EOFError, OSError, RuntimeError)):
                            ka_sel.get("/keepalive", timeout=4.0)
                finally:
                    node_a.close()
                    node_b.close()
        finally:
            origin.close()

    def test_compiled_tls_and_lb_timeouts_scale_with_connect_timeout_and_multihop(self) -> None:
        origin = RangeDownloadServer("timeout-scale-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n_single = MockProxyNode(
                    "n-to-single", pki=stack.pki, host_map=host_map, delay_ms=1200, tls_proxy=True
                )
                n_hop = MockProxyNode("n-to-hop", pki=stack.pki, host_map=host_map, tls_proxy=True)
                try:
                    st, b1 = stack.api("POST", "/nodes", n_single.as_prismray_node())
                    self.assertEqual(st, 200, b1)
                    st, b2 = stack.api("POST", "/nodes", n_hop.as_prismray_node())
                    self.assertEqual(st, 200, b2)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-to-chain",
                            "name": "TimeoutDetourChain",
                            "strategy": "selector",
                            "selected_node_id": n_hop.node_id,
                            "detour_id": n_single.node_id,
                            "node_ids": [n_hop.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-to-lb",
                            "name": "TimeoutLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "node_ids": [n_single.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-to-auto",
                            "name": "TimeoutAuto",
                            "strategy": "urltest",
                            "interval": "5m",
                            "node_ids": [n_single.node_id],
                        },
                    )
                    self.assertEqual(st, 200)

                    # At default connect_timeout_seconds=5:
                    # single-hop TLS handshake_timeout=10s, multi-hop scoped clone=13s (+3s), LB connect_timeout=10s.
                    stack.configure_e2e_defaults(connect_timeout_seconds=5)
                    st_cfg5, cfg5 = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg5, 200, cfg5)
                    doc5 = json.loads(cfg5["config"])
                    ob_single5 = next(o for o in doc5["outbounds"] if o.get("tag") == f"node-{n_single.node_id}")
                    ob_hop5 = next(
                        o for o in doc5["outbounds"] if o.get("tag") == f"node-{n_hop.node_id}--via-g-to-chain"
                    )
                    ob_lb5 = next(o for o in doc5["outbounds"] if o.get("tag") == "prismray-lb-g-to-lb")
                    self.assertEqual(ob_single5["tls"]["handshake_timeout"], "10s")
                    self.assertEqual(ob_hop5["tls"]["handshake_timeout"], "13s")
                    self.assertEqual(ob_lb5["connect_timeout"], "10s")

                    # Healthy 1.2s slow TLS node under connect_timeout_seconds=5 must pass traffic and probe
                    # cleanly without false eviction to latency=-1.
                    stack.start_group("g-to-auto")
                    code, _, _ = socks5_http_get(stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=10.0)
                    self.assertEqual(code, 200)
                    st_gp, gp_body = stack.api("POST", "/groups/g-to-auto/probe", {"mode": "urltest"}, timeout=15.0)
                    self.assertEqual(st_gp, 200, gp_body)
                    st_n, nodes_now = stack.api("GET", "/nodes")
                    self.assertEqual(st_n, 200)
                    lat_single = next(n["latency"] for n in nodes_now if n["id"] == n_single.node_id)
                    self.assertGreater(
                        lat_single,
                        0,
                        f"Slow but healthy TLS node must not be falsely marked dead: {nodes_now}",
                    )

                    # At connect_timeout_seconds=2: single-hop=5s, multi-hop scoped clone=8s, LB=4s.
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    st_cfg2, cfg2 = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg2, 200, cfg2)
                    doc2 = json.loads(cfg2["config"])
                    ob_single2 = next(o for o in doc2["outbounds"] if o.get("tag") == f"node-{n_single.node_id}")
                    ob_hop2 = next(
                        o for o in doc2["outbounds"] if o.get("tag") == f"node-{n_hop.node_id}--via-g-to-chain"
                    )
                    ob_lb2 = next(o for o in doc2["outbounds"] if o.get("tag") == "prismray-lb-g-to-lb")
                    self.assertEqual(ob_single2["tls"]["handshake_timeout"], "5s")
                    self.assertEqual(ob_hop2["tls"]["handshake_timeout"], "8s")
                    self.assertEqual(ob_lb2["connect_timeout"], "4s")
                finally:
                    n_single.close()
                    n_hop.close()
        finally:
            origin.close()


if __name__ == "__main__":
    unittest.main()
