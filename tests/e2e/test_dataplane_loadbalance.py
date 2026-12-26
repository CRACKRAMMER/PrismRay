# SPDX-License-Identifier: MPL-2.0
"""Layer 2 E2E: Real per-connection load balancing (random, round-robin, native v2 domain-hash), dynamic Top-N fastest pool, reserve spillover, retry, custom rules, and Kill Switch."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import time
import unittest

from harness import (
    CUSTOM_DOMAIN,
    DOWNLOAD_DOMAIN,
    MockProxyNode,
    PrismRayStack,
    RangeDownloadServer,
    find_free_port,
    socks5_http_get,
    wait_until,
)


def _download_chunked(
    proxy_port: int, host: str, total_size: int, num_chunks: int = 12, max_workers: int = 6
) -> bytes:
    chunk_size = (total_size + num_chunks - 1) // num_chunks
    ranges = []
    for i in range(num_chunks):
        start = i * chunk_size
        end = min(total_size - 1, start + chunk_size - 1)
        if start <= end:
            ranges.append((i, start, end))

    def fetch_one(item: tuple[int, int, int]) -> tuple[int, bytes]:
        idx, start, end = item
        code, _, body = socks5_http_get(
            proxy_port,
            host,
            80,
            "/file",
            headers={"Range": f"bytes={start}-{end}"},
            timeout=12.0,
        )
        if code != 206:
            raise AssertionError(f"Chunk {idx} expected HTTP 206, got {code}")
        expected_len = end - start + 1
        if len(body) != expected_len:
            raise AssertionError(f"Chunk {idx} len mismatch: got {len(body)}, expected {expected_len}")
        return idx, body

    parts: dict[int, bytes] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(fetch_one, r) for r in ranges]
        for fut in concurrent.futures.as_completed(futs):
            idx, data = fut.result()
            parts[idx] = data
    return b"".join(parts[i] for i in sorted(parts))


class DataPlaneLoadBalanceE2ETests(unittest.TestCase):
    def test_random_per_connection_chunked_range_download_spreads_across_nodes(self) -> None:
        origin = RangeDownloadServer("lb-rand-origin", payload_size=512 * 1024)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                nodes = [
                    MockProxyNode(f"lb-rand-{i}", pki=stack.pki, host_map=host_map)
                    for i in range(1, 4)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in nodes:
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-rand",
                            "name": "RandomLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "random",
                            "node_ids": [n.node_id for n in nodes],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-lb-rand")

                    # Verify compiled outbound uses outer thin selector wrapping native load-balance
                    st_cfg, cfg_resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg, 200, cfg_resp)
                    compiled = json.loads(cfg_resp["config"])
                    outer_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "group-g-lb-rand")
                    self.assertEqual(outer_ob["type"], "selector")
                    self.assertEqual(outer_ob["default"], "prismray-lb-g-lb-rand")
                    lb_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "prismray-lb-g-lb-rand")
                    self.assertEqual(lb_ob["type"], "load-balance")
                    self.assertEqual(lb_ob["strategy"], "random")
                    self.assertNotIn("max_nodes", lb_ob)

                    # Download 512 KiB in 18 concurrent Range chunks to the EXACT SAME host
                    reassembled = _download_chunked(
                        stack.mixed_port, DOWNLOAD_DOMAIN, len(origin.payload), num_chunks=18, max_workers=6
                    )
                    self.assertEqual(len(reassembled), len(origin.payload))
                    self.assertEqual(hashlib.sha256(reassembled).hexdigest(), origin.sha256)

                    counts = [
                        n.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0) for n in nodes
                    ]
                    self.assertEqual(sum(counts), 18, f"Expected 18 total chunk connections, got {counts}")
                    active_nodes = sum(1 for c in counts if c > 0)
                    self.assertGreaterEqual(
                        active_nodes,
                        2,
                        f"Expected per-connection random LB to spread same-host chunks across >=2 nodes, got {counts}",
                    )
                finally:
                    for n in nodes:
                        n.close()
        finally:
            origin.close()

    def test_round_robin_distributes_evenly_across_all_nodes(self) -> None:
        origin = RangeDownloadServer("lb-rr-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                nodes = [
                    MockProxyNode(f"lb-rr-{i}", pki=stack.pki, host_map=host_map)
                    for i in range(1, 4)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in nodes:
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-rr",
                            "name": "RoundRobinLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "node_ids": [n.node_id for n in nodes],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-lb-rr")

                    # Wait for startup health probe to finish so rebuildActivePool() cannot reorder mid-loop.
                    self.assertTrue(
                        wait_until(
                            lambda: all(n.snapshot_stats()["probe_completed"] >= 1 for n in nodes),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Startup probe did not complete for all 3 nodes\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)
                    for n in nodes:
                        n.reset_stats()

                    for _ in range(12):
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)

                    counts = [
                        n.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0) for n in nodes
                    ]
                    self.assertEqual(
                        counts,
                        [4, 4, 4],
                        f"Expected exact round-robin [4, 4, 4] distribution across 3 nodes, got {counts}",
                    )
                finally:
                    for n in nodes:
                        n.close()
        finally:
            origin.close()

    def test_native_load_balance_retries_transparently_around_dead_nodes(self) -> None:
        origin = RangeDownloadServer("lb-retry-origin", payload_size=256 * 1024)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n_blackhole = MockProxyNode("lb-ret-bh", pki=stack.pki, host_map=host_map, mode="blackhole")
                n_reset = MockProxyNode("lb-ret-rst", pki=stack.pki, host_map=host_map, mode="reset")
                n_ok = MockProxyNode("lb-ret-ok", pki=stack.pki, host_map=host_map, mode="healthy")
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (n_blackhole, n_reset, n_ok):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, grp = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-retry",
                            "name": "RetryLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "random",
                            "node_ids": [n_blackhole.node_id, n_reset.node_id, n_ok.node_id],
                        },
                    )
                    self.assertEqual(st, 200, grp)
                    stack.start_group("g-lb-retry")

                    # Even with 2 out of 3 nodes dead (1 blackhole + 1 reset), max_retries=2 + cooldown
                    # must transparently complete ALL 12 chunks via n_ok!
                    reassembled = _download_chunked(
                        stack.mixed_port, DOWNLOAD_DOMAIN, len(origin.payload), num_chunks=12, max_workers=4
                    )
                    self.assertEqual(hashlib.sha256(reassembled).hexdigest(), origin.sha256)
                    self.assertEqual(
                        n_ok.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 12
                    )
                    # After initial failures, dead nodes must be cooled down (not probed on all 12 chunks)
                    self.assertLess(n_blackhole.snapshot_stats()["total_connects"], 10)
                    self.assertLess(n_reset.snapshot_stats()["total_connects"], 10)
                finally:
                    n_blackhole.close()
                    n_reset.close()
                    n_ok.close()
        finally:
            origin.close()

    def test_custom_visual_rule_unaffected_by_random_load_balance(self) -> None:
        origin_dl = RangeDownloadServer("dl-origin", payload_size=4096)
        origin_custom = RangeDownloadServer("custom-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {
                    DOWNLOAD_DOMAIN: ("127.0.0.1", origin_dl.port),
                    CUSTOM_DOMAIN: ("127.0.0.1", origin_custom.port),
                }
                lb_nodes = [
                    MockProxyNode(f"lb-iso-{i}", pki=stack.pki, host_map=host_map)
                    for i in range(1, 4)
                ]
                pinned_node = MockProxyNode("n-custom-pin", pki=stack.pki, host_map=host_map)
                try:
                    for n in (*lb_nodes, pinned_node):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-iso",
                            "name": "IsoLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "node_ids": [n.node_id for n in lb_nodes],
                        },
                    )
                    self.assertEqual(st, 200)

                    stack.configure_e2e_defaults(
                        connect_timeout_seconds=2,
                        custom_rules=[
                            {
                                "id": "rule-pin-custom",
                                "name": "PinCustomDomain",
                                "enabled": True,
                                "domain_suffix": [CUSTOM_DOMAIN],
                                "outbound": pinned_node.node_id,
                            }
                        ],
                    )
                    stack.start_group("g-lb-iso")

                    self.assertTrue(
                        wait_until(
                            lambda: all(n.snapshot_stats()["probe_completed"] >= 1 for n in lb_nodes),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Startup probe did not complete for LB nodes\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)
                    for n in (*lb_nodes, pinned_node):
                        n.reset_stats()

                    for _ in range(6):
                        code, _, body = socks5_http_get(
                            stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)
                        self.assertEqual(json.loads(body)["server"], "custom-origin")

                    for _ in range(9):
                        code, _, body = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)
                        self.assertEqual(json.loads(body)["server"], "dl-origin")

                    # Custom rule traffic went 100% to pinned_node; LB traffic stayed 100% in LB pool
                    pin_stats = pinned_node.snapshot_stats()["host_connects"]
                    self.assertEqual(pin_stats.get(CUSTOM_DOMAIN, 0), 6)
                    self.assertEqual(pin_stats.get(DOWNLOAD_DOMAIN, 0), 0)

                    lb_dl_counts = [
                        n.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0) for n in lb_nodes
                    ]
                    lb_custom_counts = [
                        n.snapshot_stats()["host_connects"].get(CUSTOM_DOMAIN, 0) for n in lb_nodes
                    ]
                    self.assertEqual(sum(lb_custom_counts), 0)
                    self.assertEqual(lb_dl_counts, [3, 3, 3])
                finally:
                    for n in (*lb_nodes, pinned_node):
                        n.close()
        finally:
            origin_dl.close()
            origin_custom.close()

    def test_native_v2_domain_hash_rendezvous_affinity_and_failover(self) -> None:
        origin = RangeDownloadServer("dh-v2-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                distinct_domains = [f"site{i}.test" for i in range(1, 13)]
                affinity_subdomains = ["sub1.alpha.test", "sub2.alpha.test", "api.alpha.test"]
                host_map = {
                    d: ("127.0.0.1", origin.port)
                    for d in (*distinct_domains, *affinity_subdomains)
                }
                nodes = [
                    MockProxyNode(f"dh-{i}", pki=stack.pki, host_map=host_map)
                    for i in range(1, 4)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in nodes:
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-dh",
                            "name": "DomainHashV2",
                            "strategy": "loadbalance",
                            "load_balance_mode": "domain_hash",
                            "load_balance_shards": 0,
                            "node_ids": [n.node_id for n in nodes],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-dh")

                    # Verify native v2 Rendezvous domain-hash wrapped by thin outer selector
                    st_c, resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_c, 200, resp)
                    doc = json.loads(resp["config"])
                    outer = next(o for o in doc["outbounds"] if o.get("tag") == "group-g-dh")
                    self.assertEqual(outer["type"], "selector")
                    self.assertEqual(outer["default"], "prismray-lb-g-dh")
                    inner = next(o for o in doc["outbounds"] if o.get("tag") == "prismray-lb-g-dh")
                    self.assertEqual(inner["type"], "load-balance")
                    self.assertEqual(inner["strategy"], "domain_hash")
                    self.assertNotIn("max_nodes", inner)

                    # Wait for startup health probe so all 3 healthy nodes are in active pool
                    self.assertTrue(
                        wait_until(
                            lambda: all(n.snapshot_stats()["probe_completed"] >= 1 for n in nodes),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Startup probe did not visit all 3 nodes\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)
                    for n in nodes:
                        n.reset_stats()

                    # 1. Subdomains of alpha.test (same eTLD+1) must pin 100% to a single node
                    for _ in range(2):
                        for host in affinity_subdomains:
                            code, _, _ = socks5_http_get(
                                stack.mixed_port, host, 80, "/whoami", timeout=8.0
                            )
                            self.assertEqual(code, 200)

                    alpha_hits = [
                        sum(n.snapshot_stats()["host_connects"].get(h, 0) for h in affinity_subdomains)
                        for n in nodes
                    ]
                    self.assertEqual(sum(alpha_hits), 6, f"Expected 6 alpha.test hits, got {alpha_hits}")
                    self.assertEqual(
                        sum(1 for c in alpha_hits if c > 0),
                        1,
                        f"Expected all alpha.test subdomains to stick to 1 node, got {alpha_hits}",
                    )
                    alpha_owner_idx = alpha_hits.index(6)

                    # 2. Distinct second-level domains distribute across >=2 nodes
                    for n in nodes:
                        n.reset_stats()
                    for host in distinct_domains:
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, host, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)
                    spread_hits = [
                        sum(n.snapshot_stats()["host_connects"].get(h, 0) for h in distinct_domains)
                        for n in nodes
                    ]
                    self.assertEqual(sum(spread_hits), len(distinct_domains))
                    self.assertGreaterEqual(
                        sum(1 for c in spread_hits if c > 0),
                        2,
                        f"Expected distinct domains to spread across >=2 nodes, got {spread_hits}",
                    )

                    # 3. Blackholing alpha.test's owner fails over transparently to a healthy node
                    nodes[alpha_owner_idx].set_mode("blackhole")
                    for n in nodes:
                        n.reset_stats()
                    code, _, _ = socks5_http_get(
                        stack.mixed_port, "sub1.alpha.test", 80, "/whoami", timeout=10.0
                    )
                    self.assertEqual(code, 200)
                    surviving_hits = [
                        nodes[i].snapshot_stats()["host_connects"].get("sub1.alpha.test", 0)
                        for i in range(len(nodes))
                        if i != alpha_owner_idx
                    ]
                    self.assertEqual(
                        sum(surviving_hits),
                        1,
                        f"Expected transparent failover to healthy node, got {surviving_hits}",
                    )
                finally:
                    for n in nodes:
                        n.close()
        finally:
            origin.close()

    def test_native_v2_dynamic_top_n_fastest_pool_and_reserve_spillover(self) -> None:
        origin = RangeDownloadServer("topn-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n_slow = MockProxyNode("topn-slow-3", pki=stack.pki, host_map=host_map, delay_ms=350)
                n_fast_1 = MockProxyNode("topn-fast-1", pki=stack.pki, host_map=host_map, delay_ms=0)
                n_fast_2 = MockProxyNode("topn-fast-2", pki=stack.pki, host_map=host_map, delay_ms=0)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    # Register slow node FIRST to prove Top-N selection is latency-ranked, not list order
                    for n in (n_slow, n_fast_1, n_fast_2):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-topn",
                            "name": "Top2Fastest",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "load_balance_shards": 2,
                            "tolerance_ms": 50,
                            "node_ids": [n_slow.node_id, n_fast_1.node_id, n_fast_2.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-topn")

                    st_c, resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_c, 200, resp)
                    doc = json.loads(resp["config"])
                    lb_ob = next(o for o in doc["outbounds"] if o.get("tag") == "prismray-lb-g-topn")
                    self.assertEqual(lb_ob["type"], "load-balance")
                    self.assertEqual(lb_ob["strategy"], "round_robin")
                    self.assertEqual(lb_ob.get("max_nodes"), 2)

                    # Wait for automatic startup probe to measure RTT and rank Top-2 fastest
                    self.assertTrue(
                        wait_until(
                            lambda: all(
                                n.snapshot_stats()["probe_completed"] >= 1
                                for n in (n_slow, n_fast_1, n_fast_2)
                            ),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Startup probe did not finish across all 3 nodes\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.35)
                    for n in (n_slow, n_fast_1, n_fast_2):
                        n.reset_stats()

                    for _ in range(10):
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)

                    fast_1_hits = n_fast_1.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0)
                    fast_2_hits = n_fast_2.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0)
                    slow_hits = n_slow.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0)
                    self.assertEqual(
                        (fast_1_hits, fast_2_hits, slow_hits),
                        (5, 5, 0),
                        f"Expected Top-2 active pool [5, 5] and reserve slow node [0], got {(fast_1_hits, fast_2_hits, slow_hits)}",
                    )

                    # Blackhole active fast_1 -> reserve slow node #3 must automatically spill into active Top-2
                    n_fast_1.set_mode("blackhole")
                    for n in (n_slow, n_fast_1, n_fast_2):
                        n.reset_stats()

                    for _ in range(14):
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=10.0
                        )
                        self.assertEqual(code, 200)

                    fast_2_after = n_fast_2.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0)
                    slow_after = n_slow.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0)
                    self.assertEqual(fast_2_after + slow_after, 14)
                    self.assertGreaterEqual(
                        slow_after,
                        4,
                        f"Expected reserve node to take spillover traffic after fast_1 blackholed, got fast_2={fast_2_after}, slow={slow_after}",
                    )
                finally:
                    n_slow.close()
                    n_fast_1.close()
                    n_fast_2.close()
        finally:
            origin.close()

    def test_native_lb_direct_custom_rule_obeys_kill_switch(self) -> None:
        origin = RangeDownloadServer("lb-ks-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {CUSTOM_DOMAIN: ("127.0.0.1", origin.port)}
                n1 = MockProxyNode("lbks-1", pki=stack.pki, host_map=host_map)
                n2 = MockProxyNode("lbks-2", pki=stack.pki, host_map=host_map)
                try:
                    for n in (n1, n2):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-ks",
                            "name": "KillSwitchLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "random",
                            "node_ids": [n1.node_id, n2.node_id],
                        },
                    )
                    self.assertEqual(st, 200)

                    # Route CUSTOM_DOMAIN directly to group-g-lb-ks (bypassing top-level "proxy")
                    stack.configure_e2e_defaults(
                        connect_timeout_seconds=2,
                        outage_policy="kill_switch",
                        custom_rules=[
                            {
                                "id": "rule-direct-lb-group",
                                "name": "DirectToLBGroup",
                                "enabled": True,
                                "domain_suffix": [CUSTOM_DOMAIN],
                                "outbound": "g-lb-ks",
                            }
                        ],
                    )
                    stack.start_group("g-lb-ks")

                    st_c, resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_c, 200, resp)
                    doc = json.loads(resp["config"])
                    outer = next(o for o in doc["outbounds"] if o.get("tag") == "group-g-lb-ks")
                    self.assertEqual(outer["type"], "selector")
                    self.assertIn("prismray-lb-g-lb-ks", outer["outbounds"])
                    self.assertIn("block-out", outer["outbounds"])

                    code, _, _ = socks5_http_get(
                        stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code, 200)

                    # Take down BOTH LB nodes and drive Kill Switch until group-g-lb-ks switches to block-out
                    n1.set_mode("reset")
                    n2.set_mode("reset")

                    def ks_tripped_and_blocked() -> bool:
                        st_s, status_doc = stack.api("GET", "/process/status")
                        if st_s != 200 or not isinstance(status_doc, dict):
                            return False
                        if not status_doc.get("kill_switch_tripped"):
                            return False
                        st_cl, grp_state = stack.clash_api_get("/proxies/group-g-lb-ks")
                        return st_cl == 200 and isinstance(grp_state, dict) and grp_state.get("now") == "block-out"

                    for _ in range(6):
                        if ks_tripped_and_blocked():
                            break
                        with self.assertRaises(Exception):
                            socks5_http_get(
                                stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=4.0
                            )
                        stack.api("POST", "/groups/g-lb-ks/probe", {"mode": "urltest"}, timeout=10.0)
                        if wait_until(ks_tripped_and_blocked, timeout=3.0, interval=0.25):
                            break

                    self.assertTrue(
                        ks_tripped_and_blocked(),
                        f"Expected Kill Switch to switch outer selector group-g-lb-ks to block-out\n{stack.dump_diagnostics()}",
                    )

                    # Even after n2 becomes healthy, direct custom-rule traffic to group-g-lb-ks must stay
                    # blocked by block-out (0 connections hitting n2) until recovery probes clear Kill Switch!
                    n2.set_mode("healthy")
                    n2.reset_stats()
                    with self.assertRaises(Exception):
                        socks5_http_get(
                            stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=4.0
                        )
                    self.assertEqual(
                        n2.snapshot_stats()["host_connects"].get(CUSTOM_DOMAIN, 0),
                        0,
                        "Kill Switch must block CUSTOM_DOMAIN at outer selector group-g-lb-ks without hitting n2",
                    )

                    # Run recovery probe -> outer thin selector restores prismray-lb-g-lb-ks
                    st_np, _ = stack.api(
                        "POST",
                        "/nodes/probe",
                        {"node_ids": [n2.node_id], "mode": "urltest"},
                        timeout=15.0,
                    )
                    self.assertEqual(st_np, 200)
                    st_gp, _ = stack.api(
                        "POST", "/groups/g-lb-ks/probe", {"mode": "urltest"}, timeout=15.0
                    )
                    self.assertEqual(st_gp, 200)

                    def restored() -> bool:
                        st_cl, grp_state = stack.clash_api_get("/proxies/group-g-lb-ks")
                        if st_cl != 200 or not isinstance(grp_state, dict):
                            return False
                        if grp_state.get("now") != "prismray-lb-g-lb-ks":
                            return False
                        try:
                            c, _, _ = socks5_http_get(
                                stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=6.0
                            )
                            return c == 200
                        except Exception:
                            return False

                    self.assertTrue(
                        wait_until(restored, timeout=12.0, interval=0.4),
                        f"Expected CUSTOM_DOMAIN via group-g-lb-ks to recover after n2 restored\n{stack.dump_diagnostics()}",
                    )
                finally:
                    n1.close()
                    n2.close()
        finally:
            origin.close()

    def test_single_probe_updates_shared_live_pools_without_fanout(self) -> None:
        with PrismRayStack(with_pki=True) as stack:
            stack.configure_e2e_defaults(connect_timeout_seconds=2)
            direct = MockProxyNode("alpha--via-city", pki=stack.pki, host_map={}, mode="reset")
            other = MockProxyNode("alpha", pki=stack.pki, host_map={})
            try:
                for node in (direct, other):
                    status, body = stack.api("POST", "/nodes", node.as_prismray_node())
                    self.assertEqual(status, 200, body)
                groups = ("team", "team--via-city", "backup")
                for gid in groups:
                    status, body = stack.api("POST", "/groups", {
                        "id": gid, "name": gid, "strategy": "loadbalance",
                        "load_balance_mode": "round_robin", "interval": "10m",
                        "node_ids": [direct.node_id, other.node_id],
                    })
                    self.assertEqual(status, 200, body)
                stack.start_group(groups[1])

                def all_pools_match(failed: bool) -> bool:
                    pools = stack.api("GET", "/process/status")[1].get("live_lb_pools") or {}
                    active = {other.node_id} if failed else {direct.node_id, other.node_id}
                    missing = {direct.node_id} if failed else set()
                    return all(
                        gid in pools and set(pools[gid]["active"]) == active
                        and set(pools[gid]["failed"]) == missing for gid in groups
                    )

                self.assertTrue(wait_until(lambda: all_pools_match(True)))
                for node in (direct, other):
                    node.reset_stats()
                direct.set_mode("healthy")
                status, body = stack.api("POST", f"/nodes/{direct.node_id}/probe", {"mode": "urltest"})
                self.assertEqual(status, 200, body)
                self.assertTrue(wait_until(lambda: all_pools_match(False), timeout=4))
                self.assertEqual(other.snapshot_stats()["probe_connects"], 0)
                self.assertEqual(direct.snapshot_stats()["probe_connects"], 1)
            finally:
                direct.close()
                other.close()

    def test_older_batch_cannot_overwrite_a_newer_single_probe(self) -> None:
        with PrismRayStack(with_pki=True) as stack:
            stack.configure_e2e_defaults(connect_timeout_seconds=2)
            a = MockProxyNode("overlap-a", pki=stack.pki, host_map={})
            b = MockProxyNode("overlap-b", pki=stack.pki, host_map={})
            try:
                ids = [a.node_id, b.node_id]
                for node in (a, b):
                    status, body = stack.api("POST", "/nodes", node.as_prismray_node())
                    self.assertEqual(status, 200, body)
                status, body = stack.api("POST", "/groups", {
                    "id": "overlap", "name": "Overlap", "strategy": "loadbalance",
                    "load_balance_mode": "round_robin", "interval": "10m", "node_ids": ids,
                })
                self.assertEqual(status, 200, body)
                stack.start_group("overlap")
                self.assertTrue(wait_until(
                    lambda: all(n.snapshot_stats()["probe_completed"] > 0 for n in (a, b))
                ))
                a.reset_stats()
                a.set_mode("reset")
                b.set_mode("healthy", delay_ms=1300)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                    older = executor.submit(stack.api, "POST", "/nodes/probe", {
                        "mode": "urltest", "node_ids": ids,
                    })
                    self.assertTrue(wait_until(lambda: a.snapshot_stats()["total_connects"] > 0))
                    a.set_mode("healthy")
                    code, latest = stack.api("POST", f"/nodes/{a.node_id}/probe", {"mode": "urltest"})
                    self.assertEqual(code, 200, latest)
                    self.assertFalse(older.done(), "expected the older batch to still be running")
                    code, batch = older.result(timeout=12)
                    self.assertEqual(code, 200, batch)
                    self.assertLess(batch["by_id"][a.node_id]["latency_ms"], 0)
                saved = {n["id"]: n["latency"] for n in stack.api("GET", "/nodes")[1]}
                self.assertEqual(saved[a.node_id], latest["latency_ms"])
                self.assertEqual(saved[b.node_id], batch["by_id"][b.node_id]["latency_ms"])
                self.assertGreater(saved[b.node_id], 0)
                pool = stack.api("GET", "/process/status")[1]["live_lb_pools"]["overlap"]
                self.assertEqual(set(pool["active"]), set(ids))
                self.assertEqual(pool["failed"], [])
            finally:
                a.close()
                b.close()

    def test_r1_conflicting_group_ids_and_r2_manual_probe_recovers_without_restart(self) -> None:
        origin = RangeDownloadServer("r1-r2-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {
                    DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port),
                    CUSTOM_DOMAIN: ("127.0.0.1", origin.port),
                }
                n_a = MockProxyNode("r12-a", pki=stack.pki, host_map=host_map, mode="healthy")
                n_b = MockProxyNode("r12-b", pki=stack.pki, host_map=host_map, mode="reset")
                n_c = MockProxyNode("r12-c", pki=stack.pki, host_map=host_map, mode="healthy")
                try:
                    for n in (n_a, n_b, n_c):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    # R1: LB group "team" alongside selector group "team-lb" must never collide.
                    st, g1 = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "team",
                            "name": "TeamLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "load_balance_shards": 1,
                            "interval": "10m",
                            "node_ids": [n_a.node_id, n_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200, g1)
                    st, g2 = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "team-lb",
                            "name": "TeamSelectorSuffix",
                            "strategy": "selector",
                            "selected_node_id": n_c.node_id,
                            "node_ids": [n_c.node_id],
                        },
                    )
                    self.assertEqual(st, 200, g2)

                    stack.configure_e2e_defaults(
                        connect_timeout_seconds=2,
                        custom_rules=[
                            {
                                "id": "rule-team-lb-suffix",
                                "name": "RouteToSuffixSelector",
                                "enabled": True,
                                "domain_suffix": [CUSTOM_DOMAIN],
                                "outbound": "team-lb",
                            }
                        ],
                    )
                    stack.start_group("team")

                    # Wait for startup probe so n_a is active and n_b is marked probeFailed.
                    self.assertTrue(
                        wait_until(
                            lambda: n_a.snapshot_stats()["probe_completed"] >= 1
                            and n_b.snapshot_stats()["total_connects"] >= 1,
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Initial LB startup probe did not complete\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)

                    # Both groups serve traffic cleanly without collision.
                    code1, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code1, 200)
                    code2, _, _ = socks5_http_get(
                        stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code2, 200)
                    self.assertGreaterEqual(
                        n_c.snapshot_stats()["host_connects"].get(CUSTOM_DOMAIN, 0), 1
                    )

                    def initial_pool_ready() -> dict[str, object] | None:
                        st_p, status_doc = stack.api("GET", "/process/status")
                        if st_p != 200 or not isinstance(status_doc, dict):
                            return None
                        pool = (status_doc.get("live_lb_pools") or {}).get("team") or {}
                        if pool.get("active") == [n_a.node_id] and n_b.node_id in (pool.get("failed") or []):
                            return status_doc
                        return None

                    status0 = wait_until(initial_pool_ready, timeout=5.0, interval=0.25)
                    self.assertIsNotNone(
                        status0,
                        f"Expected live_lb_pools['team'] active=[{n_a.node_id}] failed=[{n_b.node_id}], "
                        f"got {stack.api('GET', '/process/status')[1]}",
                    )
                    pid_before = status0.get("singbox_pid", 0)
                    self.assertGreater(pid_before, 0)

                    # R2: Flip health (A fails, B becomes healthy) and run manual /groups/team/probe.
                    n_a.set_mode("reset")
                    n_b.set_mode("healthy")
                    n_b.reset_stats()
                    st_pr, pr_body = stack.api(
                        "POST", "/groups/team/probe", {"mode": "urltest"}, timeout=15.0
                    )
                    self.assertEqual(st_pr, 200, pr_body)

                    # Business traffic must recover onto n_b immediately without restarting sing-box!
                    code3, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code3, 200)
                    self.assertGreaterEqual(
                        n_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                    )
                    st_p1, status1 = stack.api("GET", "/process/status")
                    self.assertEqual(st_p1, 200, status1)
                    self.assertEqual(
                        status1.get("singbox_pid"),
                        pid_before,
                        "R2 recovery must not restart sing-box",
                    )
                    live_pools1 = status1.get("live_lb_pools") or {}
                    self.assertEqual((live_pools1.get("team") or {}).get("active"), [n_b.node_id])

                    # Flip back (B fails, A healthy) and recover via POST /nodes/probe (single-node probe path).
                    n_b.set_mode("reset")
                    n_a.set_mode("healthy")
                    n_a.reset_stats()
                    st_np, np_body = stack.api(
                        "POST",
                        "/nodes/probe",
                        {"node_ids": [n_a.node_id], "mode": "urltest"},
                        timeout=15.0,
                    )
                    self.assertEqual(st_np, 200, np_body)
                    code4, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code4, 200)
                    self.assertGreaterEqual(
                        n_a.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                    )
                    st_p2, status2 = stack.api("GET", "/process/status")
                    self.assertEqual(st_p2, 200, status2)
                    self.assertEqual(status2.get("singbox_pid"), pid_before)
                finally:
                    n_a.close()
                    n_b.close()
                    n_c.close()
        finally:
            origin.close()

    def test_load_balance_group_supported_as_upstream_detour(self) -> None:
        origin = RangeDownloadServer("lb-detour-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                # Landing node connects to origin; relay nodes forward to landing node.
                landing = MockProxyNode(
                    "lb-dt-landing",
                    pki=stack.pki,
                    host_map={DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)},
                )
                relay_host_map = {
                    "landing.e2e.invalid": ("127.0.0.1", landing.port),
                }
                relays = [
                    MockProxyNode(f"lb-dt-r{i}", pki=stack.pki, host_map=relay_host_map)
                    for i in (1, 2)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for r in relays:
                        st, body = stack.api("POST", "/nodes", r.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, g_rel = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-relay",
                            "name": "LBRelay",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "node_ids": [r.node_id for r in relays],
                        },
                    )
                    self.assertEqual(st, 200, g_rel)

                    landing_doc = landing.as_prismray_node()
                    landing_doc["address"] = "landing.e2e.invalid"
                    landing_doc["detour_id"] = "g-lb-relay"
                    st, body = stack.api("POST", "/nodes", landing_doc)
                    self.assertEqual(st, 200, body)

                    st_conn, conn_resp = stack.api(
                        "POST",
                        "/process/connect",
                        {"node_id": landing.node_id, "tun": False},
                        timeout=20.0,
                    )
                    self.assertEqual(st_conn, 200, conn_resp)

                    self.assertTrue(
                        wait_until(
                            lambda: all(r.snapshot_stats()["probe_completed"] >= 1 for r in relays),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"LB relay startup probe did not complete\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)
                    for r in relays:
                        r.reset_stats()
                    landing.reset_stats()

                    for _ in range(6):
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)

                    self.assertEqual(
                        landing.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 6
                    )
                    relay_hits = [
                        r.snapshot_stats()["host_connects"].get("landing.e2e.invalid", 0)
                        for r in relays
                    ]
                    self.assertEqual(
                        relay_hits,
                        [3, 3],
                        f"Expected upstream LB detour to balance across both relays [3, 3], got {relay_hits}",
                    )
                finally:
                    landing.close()
                    for r in relays:
                        r.close()
        finally:
            origin.close()

    def test_r1_full_suffix_collision_matrix_persists_across_server_restart(self) -> None:
        origin = RangeDownloadServer("r1-restart-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                legacy_domains = [f"legacy{i}.example" for i in range(12)]
                host_map = {
                    DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port),
                    CUSTOM_DOMAIN: ("127.0.0.1", origin.port),
                    **{d: ("127.0.0.1", origin.port) for d in legacy_domains},
                }
                n_lb1 = MockProxyNode("r1m-lb1", pki=stack.pki, host_map=host_map)
                n_lb2 = MockProxyNode("r1m-lb2", pki=stack.pki, host_map=host_map)
                n_sel = MockProxyNode("r1m-sel", pki=stack.pki, host_map=host_map)
                n_auto = MockProxyNode("r1m-auto", pki=stack.pki, host_map=host_map)
                n_s0 = MockProxyNode("r1m-s0", pki=stack.pki, host_map=host_map)
                listener_port = find_free_port()
                try:
                    for n in (n_lb1, n_lb2, n_sel, n_auto, n_s0):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    # Legacy LB shape: omit load_balance_mode, pass load_balance_shards=0.
                    st, g_lb = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "team",
                            "name": "TeamLegacyLB",
                            "strategy": "loadbalance",
                            "load_balance_shards": 0,
                            "node_ids": [n_lb1.node_id, n_lb2.node_id],
                        },
                    )
                    self.assertEqual(st, 200, g_lb)
                    # Coexisting suffix-colliding group IDs that previously broke compilation.
                    for gid, strat, nid in (
                        ("team-lb", "selector", n_sel.node_id),
                        ("team-auto", "urltest", n_auto.node_id),
                        ("team-s0", "selector", n_s0.node_id),
                    ):
                        payload = {
                            "id": gid,
                            "name": f"Grp-{gid}",
                            "strategy": strat,
                            "node_ids": [nid],
                        }
                        if strat == "selector":
                            payload["selected_node_id"] = nid
                        st_g, g_body = stack.api("POST", "/groups", payload)
                        self.assertEqual(st_g, 200, g_body)

                    st_lis, lis_body = stack.api(
                        "POST",
                        "/listeners",
                        {
                            "id": "lis-team-auto",
                            "name": "TeamAutoListener",
                            "protocol": "mixed",
                            "address": "127.0.0.1",
                            "port": listener_port,
                            "target_group_id": "team-auto",
                            "enabled": True,
                            "node_ids": [],
                        },
                    )
                    self.assertEqual(st_lis, 200, lis_body)

                    stack.configure_e2e_defaults(
                        connect_timeout_seconds=2,
                        custom_rules=[
                            {
                                "id": "rule-to-team-lb",
                                "name": "RuleToTeamLb",
                                "enabled": True,
                                "domain_suffix": [CUSTOM_DOMAIN],
                                "outbound": "team-lb",
                            }
                        ],
                    )

                    for phase in ("initial", "after_restart"):
                        if phase == "after_restart":
                            stack.restart_server()
                            st_gs, groups_now = stack.api("GET", "/groups")
                            self.assertEqual(st_gs, 200, groups_now)
                            self.assertEqual(
                                sorted(g["id"] for g in groups_now),
                                ["team", "team-auto", "team-lb", "team-s0"],
                            )

                        stack.start_group("team")
                        st_cfg, cfg_resp = stack.api("GET", "/config/compiled")
                        self.assertEqual(st_cfg, 200, cfg_resp)
                        compiled = json.loads(cfg_resp["config"])
                        tags = [o.get("tag") for o in compiled["outbounds"] if o.get("tag")]
                        self.assertEqual(len(tags), len(set(tags)), f"Duplicate tags in {phase}: {tags}")
                        lb_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "prismray-lb-team")
                        # Legacy omitted load_balance_mode defaults to domain_hash to preserve pre-v2.1 semantics.
                        self.assertEqual(lb_ob["strategy"], "domain_hash")
                        self.assertNotIn("max_nodes", lb_ob)

                        self.assertTrue(
                            wait_until(
                                lambda: all(
                                    n.snapshot_stats()["probe_completed"] >= 1 for n in (n_lb1, n_lb2)
                                ),
                                timeout=10.0,
                                interval=0.15,
                            ),
                            f"LB startup probe did not finish ({phase})\n{stack.dump_diagnostics()}",
                        )
                        time.sleep(0.2)
                        for n in (n_lb1, n_lb2, n_sel, n_auto):
                            n.reset_stats()

                        # 1. Main mixed port -> legacy LB group "team" spreads distinct domains across both nodes.
                        for d in legacy_domains:
                            code, _, _ = socks5_http_get(
                                stack.mixed_port, d, 80, "/whoami", timeout=8.0
                            )
                            self.assertEqual(code, 200)
                        lb_hits = [
                            sum(n.snapshot_stats()["host_connects"].get(d, 0) for d in legacy_domains)
                            for n in (n_lb1, n_lb2)
                        ]
                        self.assertEqual(sum(lb_hits), len(legacy_domains))
                        self.assertTrue(
                            all(c >= 1 for c in lb_hits),
                            f"Expected legacy LB group to spread across both nodes on phase={phase}, got {lb_hits}",
                        )

                        # 2. Custom rule -> colliding selector group "team-lb".
                        code_c, _, _ = socks5_http_get(
                            stack.mixed_port, CUSTOM_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code_c, 200)
                        self.assertEqual(
                            n_sel.snapshot_stats()["host_connects"].get(CUSTOM_DOMAIN, 0), 1
                        )

                        # 3. Dedicated listener -> colliding urltest group "team-auto".
                        code_l, _, _ = socks5_http_get(
                            listener_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code_l, 200)
                        self.assertEqual(
                            n_auto.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                        )
                finally:
                    for n in (n_lb1, n_lb2, n_sel, n_auto, n_s0):
                        n.close()
        finally:
            origin.close()

    def test_r2_manual_probe_recovers_random_and_domain_hash_without_restart(self) -> None:
        origin = RangeDownloadServer("r2-modes-origin", payload_size=4096)
        try:
            for mode, top_n in (("random", 0), ("domain_hash", 1)):
                with self.subTest(mode=mode, max_nodes=top_n):
                    with PrismRayStack(with_pki=True) as stack:
                        assert stack.pki is not None
                        host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                        n_a = MockProxyNode("r2m-a", pki=stack.pki, host_map=host_map, mode="healthy")
                        n_b = MockProxyNode("r2m-b", pki=stack.pki, host_map=host_map, mode="reset")
                        try:
                            stack.configure_e2e_defaults(connect_timeout_seconds=2)
                            for n in (n_a, n_b):
                                st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                                self.assertEqual(st, 200, body)

                            gid = f"g-r2-{mode}"
                            st, g_body = stack.api(
                                "POST",
                                "/groups",
                                {
                                    "id": gid,
                                    "name": f"R2-{mode}",
                                    "strategy": "loadbalance",
                                    "load_balance_mode": mode,
                                    "load_balance_shards": top_n,
                                    "interval": "10m",
                                    "node_ids": [n_a.node_id, n_b.node_id],
                                },
                            )
                            self.assertEqual(st, 200, g_body)
                            stack.start_group(gid)

                            self.assertTrue(
                                wait_until(
                                    lambda: n_a.snapshot_stats()["probe_completed"] >= 1
                                    and n_b.snapshot_stats()["total_connects"] >= 1,
                                    timeout=10.0,
                                    interval=0.15,
                                ),
                                f"Startup probe incomplete for {mode}/{top_n}\n{stack.dump_diagnostics()}",
                            )
                            code0, _, _ = socks5_http_get(
                                stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                            )
                            self.assertEqual(code0, 200)

                            def pool_matches(expected_active: str) -> dict[str, object] | None:
                                st_p, doc = stack.api("GET", "/process/status")
                                if st_p != 200 or not isinstance(doc, dict):
                                    return None
                                pool = (doc.get("live_lb_pools") or {}).get(gid) or {}
                                return doc if pool.get("active") == [expected_active] else None

                            st0 = wait_until(lambda: pool_matches(n_a.node_id), timeout=5.0, interval=0.2)
                            self.assertIsNotNone(st0, f"Expected initial active=[{n_a.node_id}] for {mode}")
                            pid_before = st0.get("singbox_pid", 0)
                            self.assertGreater(pid_before, 0)

                            # Swap health: A fails, B recovers; ONE manual group probe must restore immediately.
                            n_a.set_mode("reset")
                            n_b.set_mode("healthy")
                            n_b.reset_stats()
                            st_pr, pr_body = stack.api(
                                "POST", f"/groups/{gid}/probe", {"mode": "urltest"}, timeout=15.0
                            )
                            self.assertEqual(st_pr, 200, pr_body)

                            code1, _, _ = socks5_http_get(
                                stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                            )
                            self.assertEqual(code1, 200)
                            self.assertGreaterEqual(
                                n_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                            )
                            st1 = wait_until(lambda: pool_matches(n_b.node_id), timeout=5.0, interval=0.2)
                            self.assertIsNotNone(st1, f"Expected live_lb_pools active=[{n_b.node_id}] for {mode}")
                            self.assertEqual(
                                st1.get("singbox_pid"),
                                pid_before,
                                f"R2 manual probe recovery must not restart sing-box ({mode}/{top_n})",
                            )
                        finally:
                            n_a.close()
                            n_b.close()
        finally:
            origin.close()

    def test_native_lb_direct_fallback_switches_to_direct_and_recovers(self) -> None:
        origin = RangeDownloadServer("lb-df-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n_a = MockProxyNode("lbdf-a", pki=stack.pki, host_map=host_map, mode="healthy")
                n_b = MockProxyNode("lbdf-b", pki=stack.pki, host_map=host_map, mode="reset")
                try:
                    stack.isolate_rule_sync()
                    stack.configure_e2e_defaults(
                        connect_timeout_seconds=2, outage_policy="direct_fallback"
                    )
                    for n in (n_a, n_b):
                        st, body = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-lb-df",
                            "name": "DirectFallbackLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "load_balance_shards": 1,
                            "interval": "3m",
                            "node_ids": [n_a.node_id, n_b.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-lb-df")

                    self.assertTrue(
                        wait_until(lambda: n_a.snapshot_stats()["probe_completed"] >= 1, timeout=10.0)
                    )
                    code0, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code0, 200)
                    st_s0, status0 = stack.api("GET", "/process/status")
                    self.assertEqual(st_s0, 200)
                    pid_before = status0.get("singbox_pid", 0)
                    self.assertGreater(pid_before, 0)

                    # Take down remaining node A -> outage must switch BOTH proxy & group-g-lb-df to direct.
                    n_a.set_mode("reset")

                    def fallback_engaged() -> bool:
                        s_code, s_doc = stack.api("GET", "/process/status")
                        if s_code != 200 or not s_doc.get("outage_active"):
                            return False
                        c1, grp_st = stack.clash_api_get("/proxies/group-g-lb-df")
                        c2, prx_st = stack.clash_api_get("/proxies/proxy")
                        return (
                            c1 == 200
                            and c2 == 200
                            and grp_st.get("now") == "direct"
                            and prx_st.get("now") == "direct"
                        )

                    for _ in range(6):
                        if fallback_engaged():
                            break
                        # Drive the passive failure detector with actual user traffic.
                        # Group probes alone do not simulate failed client connections.
                        with self.assertRaises((OSError, EOFError, RuntimeError)):
                            socks5_http_get(
                                stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=4.0
                            )
                        stack.api("POST", "/groups/g-lb-df/probe", {"mode": "urltest"}, timeout=15.0)
                        if wait_until(fallback_engaged, timeout=3.0, interval=0.25):
                            break

                    self.assertTrue(
                        fallback_engaged(),
                        f"Expected direct_fallback to switch proxy and group-g-lb-df to direct\n"
                        f"{stack.dump_diagnostics()}",
                    )

                    # Restore node B and run manual group probe -> selectors must restore without restart.
                    n_b.set_mode("healthy")
                    n_b.reset_stats()
                    st_pr, pr_body = stack.api(
                        "POST", "/groups/g-lb-df/probe", {"mode": "urltest"}, timeout=15.0
                    )
                    self.assertEqual(st_pr, 200, pr_body)

                    def fallback_restored() -> bool:
                        s_code, s_doc = stack.api("GET", "/process/status")
                        if s_code != 200 or s_doc.get("outage_active"):
                            return False
                        c1, grp_st = stack.clash_api_get("/proxies/group-g-lb-df")
                        c2, prx_st = stack.clash_api_get("/proxies/proxy")
                        return (
                            c1 == 200
                            and c2 == 200
                            and grp_st.get("now") == "prismray-lb-g-lb-df"
                            and prx_st.get("now") == "group-g-lb-df"
                        )

                    self.assertTrue(
                        wait_until(fallback_restored, timeout=10.0, interval=0.25),
                        f"Expected direct_fallback to restore group-g-lb-df cleanly\n{stack.dump_diagnostics()}",
                    )
                    code1, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code1, 200)
                    self.assertGreaterEqual(
                        n_b.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 1
                    )
                    st_s1, status1 = stack.api("GET", "/process/status")
                    self.assertEqual(st_s1, 200)
                    self.assertEqual(status1.get("singbox_pid"), pid_before)
                finally:
                    n_a.close()
                    n_b.close()
        finally:
            origin.close()

    def test_r4_domain_hash_psl_registrable_domains_and_private_suffixes(self) -> None:
        origin = RangeDownloadServer("r4-psl-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                co_uk_subs = ["a.tenant1.co.uk", "b.tenant1.co.uk", "api.tenant1.co.uk"]
                gh_subs = ["v1.proj1.github.io", "v2.proj1.github.io", "cdn.proj1.github.io"]
                gh_distinct = [f"proj{i}.github.io" for i in range(12)]
                ar_distinct = [f"site{i}.com.ar" for i in range(12)]
                il_distinct = [f"shop{i}.co.il" for i in range(12)]
                all_hosts = [*co_uk_subs, *gh_subs, *gh_distinct, *ar_distinct, *il_distinct]
                host_map = {h: ("127.0.0.1", origin.port) for h in all_hosts}
                nodes = [
                    MockProxyNode(f"psl-{i}", pki=stack.pki, host_map=host_map)
                    for i in range(1, 4)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in nodes:
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-psl",
                            "name": "PSLDomainHash",
                            "strategy": "loadbalance",
                            "load_balance_mode": "domain_hash",
                            "load_balance_shards": 0,
                            "node_ids": [n.node_id for n in nodes],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-psl")

                    self.assertTrue(
                        wait_until(
                            lambda: all(n.snapshot_stats()["probe_completed"] >= 1 for n in nodes),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Startup probe incomplete for PSL test\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)

                    # 1. Subdomains of the same ICANN (co.uk) or Private (github.io) registrable domain stick to 1 node.
                    for label, sub_group in (("co.uk", co_uk_subs), ("github.io", gh_subs)):
                        for n in nodes:
                            n.reset_stats()
                        for _ in range(2):
                            for h in sub_group:
                                code, _, _ = socks5_http_get(
                                    stack.mixed_port, h, 80, "/whoami", timeout=8.0
                                )
                                self.assertEqual(code, 200)
                        hits = [
                            sum(n.snapshot_stats()["host_connects"].get(h, 0) for h in sub_group)
                            for n in nodes
                        ]
                        self.assertEqual(sum(hits), len(sub_group) * 2)
                        self.assertEqual(
                            sum(1 for c in hits if c > 0),
                            1,
                            f"Subdomains of same {label} registrable domain must stick to 1 node, got {hits}",
                        )

                    # 2. Distinct registrable domains under github.io, com.ar, and co.il MUST NOT collapse to 1 node.
                    for suffix_label, host_list in (
                        ("github.io", gh_distinct),
                        ("com.ar", ar_distinct),
                        ("co.il", il_distinct),
                    ):
                        for n in nodes:
                            n.reset_stats()
                        for h in host_list:
                            code, _, _ = socks5_http_get(
                                stack.mixed_port, h, 80, "/whoami", timeout=8.0
                            )
                            self.assertEqual(code, 200)
                        spread = [
                            sum(n.snapshot_stats()["host_connects"].get(h, 0) for h in host_list)
                            for n in nodes
                        ]
                        self.assertEqual(sum(spread), len(host_list))
                        self.assertGreaterEqual(
                            sum(1 for c in spread if c > 0),
                            2,
                            f"Independent {suffix_label} sites collapsed to 1 node (broken PSL extraction): {spread}",
                        )
                finally:
                    for n in nodes:
                        n.close()
        finally:
            origin.close()

    def test_load_balance_group_detour_for_group_cycle_guard_and_tailscale_reject(self) -> None:
        origin = RangeDownloadServer("lb-grp-detour-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                landing = MockProxyNode(
                    "lb-gd-landing",
                    pki=stack.pki,
                    host_map={DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)},
                )
                relay_host_map = {"landing-grp.e2e.invalid": ("127.0.0.1", landing.port)}
                relays = [
                    MockProxyNode(f"lb-gd-r{i}", pki=stack.pki, host_map=relay_host_map)
                    for i in (1, 2)
                ]
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for r in relays:
                        st, body = stack.api("POST", "/nodes", r.as_prismray_node())
                        self.assertEqual(st, 200, body)

                    landing_doc = landing.as_prismray_node()
                    landing_doc["address"] = "landing-grp.e2e.invalid"
                    st, body = stack.api("POST", "/nodes", landing_doc)
                    self.assertEqual(st, 200, body)

                    st, g_rel = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-gd-relay",
                            "name": "GroupLBRelay",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "node_ids": [r.node_id for r in relays],
                        },
                    )
                    self.assertEqual(st, 200, g_rel)

                    # Downstream selector group uses the LB group as its upstream detour_id.
                    st, g_down = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-gd-down",
                            "name": "DownstreamSelector",
                            "strategy": "selector",
                            "selected_node_id": landing.node_id,
                            "detour_id": "g-gd-relay",
                            "node_ids": [landing.node_id],
                        },
                    )
                    self.assertEqual(st, 200, g_down)

                    # Negative guard 1: detour cycle g-gd-relay -> g-gd-down -> g-gd-relay MUST return 400
                    # and leave DB clean (detour_id stays empty).
                    st_cyc, cyc_body = stack.api(
                        "PUT",
                        "/groups/g-gd-relay",
                        {
                            "id": "g-gd-relay",
                            "name": "GroupLBRelay",
                            "strategy": "loadbalance",
                            "load_balance_mode": "round_robin",
                            "detour_id": "g-gd-down",
                            "node_ids": [r.node_id for r in relays],
                        },
                    )
                    self.assertEqual(st_cyc, 400, f"Expected 400 on LB detour cycle, got {st_cyc}: {cyc_body}")
                    st_gs, groups_after = stack.api("GET", "/groups")
                    self.assertEqual(st_gs, 200)
                    rel_saved = next(g for g in groups_after if g["id"] == "g-gd-relay")
                    self.assertEqual(rel_saved.get("detour_id", ""), "")

                    # Negative guard 2: Tailscale detour_id MUST still reject LB groups with 400.
                    st_ts, ts_body = stack.api(
                        "PUT",
                        "/tailscale",
                        {"enabled": False, "detour_id": "g-gd-relay"},
                    )
                    self.assertEqual(
                        st_ts,
                        400,
                        f"Tailscale detour_id must reject loadbalance groups with 400, got {st_ts}: {ts_body}",
                    )

                    # Positive data-plane proof: downstream group balances [3, 3] through upstream LB group.
                    stack.start_group("g-gd-down")
                    self.assertTrue(
                        wait_until(
                            lambda: all(r.snapshot_stats()["probe_completed"] >= 1 for r in relays),
                            timeout=10.0,
                            interval=0.15,
                        ),
                        f"Upstream LB relay startup probe incomplete\n{stack.dump_diagnostics()}",
                    )
                    time.sleep(0.25)
                    for r in relays:
                        r.reset_stats()
                    landing.reset_stats()

                    for _ in range(6):
                        code, _, _ = socks5_http_get(
                            stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                        )
                        self.assertEqual(code, 200)
                    self.assertEqual(
                        landing.snapshot_stats()["host_connects"].get(DOWNLOAD_DOMAIN, 0), 6
                    )
                    relay_hits = [
                        r.snapshot_stats()["host_connects"].get("landing-grp.e2e.invalid", 0)
                        for r in relays
                    ]
                    self.assertEqual(
                        relay_hits,
                        [3, 3],
                        f"Expected downstream group detour via LB to balance [3, 3], got {relay_hits}",
                    )

                    # Fail relay 1 -> upstream LB retries transparently onto relay 2.
                    relays[0].set_mode("reset")
                    relays[1].reset_stats()
                    code_fo, _, _ = socks5_http_get(
                        stack.mixed_port, DOWNLOAD_DOMAIN, 80, "/whoami", timeout=8.0
                    )
                    self.assertEqual(code_fo, 200)
                    self.assertGreaterEqual(
                        relays[1].snapshot_stats()["host_connects"].get("landing-grp.e2e.invalid", 0), 1
                    )
                finally:
                    landing.close()
                    for r in relays:
                        r.close()
        finally:
            origin.close()


if __name__ == "__main__":
    unittest.main()
