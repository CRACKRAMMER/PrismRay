# SPDX-License-Identifier: MPL-2.0
"""Layer 2 E2E: Real per-connection load balancing (random & round-robin), chunked download acceleration, retry, custom rules, and legacy domain_hash eviction."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import unittest

from harness import (
    CUSTOM_DOMAIN,
    DOWNLOAD_DOMAIN,
    MockProxyNode,
    PrismRayStack,
    RangeDownloadServer,
    socks5_http_get,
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

                    # Verify compiled outbound uses native type="load-balance", strategy="random"
                    st_cfg, cfg_resp = stack.api("GET", "/config/compiled")
                    self.assertEqual(st_cfg, 200, cfg_resp)
                    compiled = json.loads(cfg_resp["config"])
                    lb_ob = next(o for o in compiled["outbounds"] if o.get("tag") == "group-g-lb-rand")
                    self.assertEqual(lb_ob["type"], "load-balance")
                    self.assertEqual(lb_ob["strategy"], "random")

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

    def test_legacy_domain_hash_evicts_dead_shard_on_probe(self) -> None:
        origin = RangeDownloadServer("dh-origin", payload_size=4096)
        try:
            with PrismRayStack(with_pki=True) as stack:
                assert stack.pki is not None
                host_map = {DOWNLOAD_DOMAIN: ("127.0.0.1", origin.port)}
                n1 = MockProxyNode("dh-1", pki=stack.pki, host_map=host_map)
                n2 = MockProxyNode("dh-2", pki=stack.pki, host_map=host_map)
                n3 = MockProxyNode("dh-3", pki=stack.pki, host_map=host_map)
                try:
                    stack.configure_e2e_defaults(connect_timeout_seconds=2)
                    for n in (n1, n2, n3):
                        st, _ = stack.api("POST", "/nodes", n.as_prismray_node())
                        self.assertEqual(st, 200)

                    st, _ = stack.api(
                        "POST",
                        "/groups",
                        {
                            "id": "g-dh",
                            "name": "DomainHashLB",
                            "strategy": "loadbalance",
                            "load_balance_mode": "domain_hash",
                            "load_balance_shards": 3,
                            "node_ids": [n1.node_id, n2.node_id, n3.node_id],
                        },
                    )
                    self.assertEqual(st, 200)
                    stack.start_group("g-dh")

                    def shard_defaults() -> list[str]:
                        st_c, resp = stack.api("GET", "/config/compiled")
                        self.assertEqual(st_c, 200, resp)
                        doc = json.loads(resp["config"])
                        return [
                            o["default"]
                            for o in doc["outbounds"]
                            if str(o.get("tag", "")).startswith("lb-shard-g-dh-")
                        ]

                    self.assertEqual(len(shard_defaults()), 3)
                    self.assertIn("node-dh-1", shard_defaults())

                    # Reproduce LB-1: n1 fails and its DB latency becomes -1 BEFORE group probe runs
                    n1.set_mode("blackhole")
                    st_np, _ = stack.api(
                        "POST", "/nodes/probe", {"node_ids": [n1.node_id], "mode": "urltest"}, timeout=15.0
                    )
                    self.assertEqual(st_np, 200)

                    # Now group probe must still detect live_lb_shards mismatch and evict node-dh-1!
                    st_gp, gp_resp = stack.api(
                        "POST", "/groups/g-dh/probe", {"mode": "urltest"}, timeout=20.0
                    )
                    self.assertEqual(st_gp, 200, gp_resp)

                    after_shards = shard_defaults()
                    self.assertEqual(len(after_shards), 2, f"Expected 2 surviving shards, got {after_shards}")
                    self.assertNotIn("node-dh-1", after_shards)
                    self.assertCountEqual(after_shards, ["node-dh-2", "node-dh-3"])
                finally:
                    n1.close()
                    n2.close()
                    n3.close()
        finally:
            origin.close()


if __name__ == "__main__":
    unittest.main()
