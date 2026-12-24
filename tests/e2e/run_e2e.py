#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unified layered E2E test runner for PrismRay."""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import time
import unittest

E2E_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parents[1]
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

from harness import resolve_server_binary, resolve_singbox_binary  # noqa: E402


def _run_script(label: str, script_path: pathlib.Path, env: dict[str, str]) -> tuple[bool, float]:
    t0 = time.monotonic()
    print(f"\n==> [Layer 1 script] {label}", flush=True)
    proc = subprocess.run([sys.executable, str(script_path)], cwd=str(REPO_ROOT), env=env)
    dt = time.monotonic() - t0
    ok = proc.returncode == 0
    print(f"    {'PASS' if ok else 'FAIL'} ({dt:.2f}s)", flush=True)
    return ok, dt


def _run_unittest_module(label: str, module_name: str) -> tuple[bool, float, int]:
    t0 = time.monotonic()
    print(f"\n==> {label} ({module_name})", flush=True)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName(module_name)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    dt = time.monotonic() - t0
    ok = result.wasSuccessful()
    return ok, dt, result.testsRun


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PrismRay layered E2E test suite.")
    parser.add_argument(
        "--layer",
        choices=("all", "1", "2", "3"),
        default="all",
        help="Which E2E layer(s) to execute (default: all).",
    )
    parser.add_argument(
        "--skip-legacy-scripts",
        action="store_true",
        help="Skip running existing scripts/test_*_backend.py checks.",
    )
    parser.add_argument(
        "--skip-headless",
        action="store_true",
        help="Skip scripts/test_headless_backend.py (e.g. in backend-only CI jobs without frontend/dist).",
    )
    parser.add_argument(
        "--with-browser",
        action="store_true",
        help="Optional Layer 4 browser UI hook (skipped unless a browser harness is configured).",
    )
    args = parser.parse_args()

    server_bin = resolve_server_binary()
    singbox_bin = resolve_singbox_binary()
    os.environ["PRISMRAY_TEST_BINARY"] = str(server_bin)
    os.environ["PRISMRAY_SINGBOX_BINARY"] = str(singbox_bin)
    os.environ["SINGBOX_TEST_BINARY"] = str(singbox_bin)

    web_dir_env = os.environ.get("PRISMRAY_WEB_DIR", "").strip()
    web_dir = pathlib.Path(web_dir_env).resolve() if web_dir_env else (REPO_ROOT / "frontend" / "dist")
    if web_dir.is_dir():
        os.environ["PRISMRAY_WEB_DIR"] = str(web_dir)

    print(f"PrismRay E2E Suite")
    print(f"  prismray-server : {server_bin}")
    print(f"  sing-box        : {singbox_bin}")
    print(f"  web-dir         : {web_dir if web_dir.is_dir() else '(not built)'}", flush=True)

    summary: list[tuple[str, bool, float]] = []
    child_env = os.environ.copy()

    if args.layer in ("all", "1"):
        if not args.skip_legacy_scripts:
            for name, rel in (
                ("Desktop backend", "scripts/test_desktop_backend.py"),
                ("Subscription backend", "scripts/test_subscription_backend.py"),
            ):
                ok, dt = _run_script(name, REPO_ROOT / rel, child_env)
                summary.append((name, ok, dt))
            if not args.skip_headless and web_dir.is_dir():
                ok, dt = _run_script(
                    "Headless Web backend", REPO_ROOT / "scripts/test_headless_backend.py", child_env
                )
                summary.append(("Headless Web backend", ok, dt))

        ok, dt, count = _run_unittest_module("Layer 1: Control Plane & Routing", "test_control_plane_ws")
        summary.append((f"Layer 1 Control Plane ({count} tests)", ok, dt))

    if args.layer in ("all", "2"):
        ok, dt, count = _run_unittest_module(
            "Layer 2: Real Data-Plane Failover & Refresh", "test_dataplane_failover"
        )
        summary.append((f"Layer 2 Failover ({count} tests)", ok, dt))

        ok, dt, count = _run_unittest_module(
            "Layer 2: Real Data-Plane Per-Connection Load Balance", "test_dataplane_loadbalance"
        )
        summary.append((f"Layer 2 Load Balance ({count} tests)", ok, dt))

    if args.layer in ("all", "3"):
        ok, dt, count = _run_unittest_module(
            "Layer 3: Security & Input Hardening Regressions", "test_security_regressions"
        )
        summary.append((f"Layer 3 Security ({count} tests)", ok, dt))

    if args.with_browser:
        browser_hook = os.environ.get("PRISMRAY_E2E_BROWSER_CMD", "").strip()
        if browser_hook:
            t0 = time.monotonic()
            print(f"\n==> [Layer 4 Browser] {browser_hook}", flush=True)
            proc = subprocess.run(browser_hook, shell=True, cwd=str(REPO_ROOT), env=child_env)
            dt = time.monotonic() - t0
            summary.append(("Layer 4 Browser", proc.returncode == 0, dt))
        else:
            print(
                "\n==> [Layer 4 Browser] Skipped (set PRISMRAY_E2E_BROWSER_CMD to run external browser checks)",
                flush=True,
            )

    print("\n=== PrismRay E2E Summary ===")
    all_ok = True
    for name, ok, dt in summary:
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {name:<48} ({dt:.2f}s)")
        if not ok:
            all_ok = False
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
