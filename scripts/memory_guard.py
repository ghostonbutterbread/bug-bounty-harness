#!/usr/bin/env python3
"""Read-only host memory pressure guard for BBH agents.

`check` reports whether this node has enough headroom for an unguarded intensive
run such as a new Docker container, large local scan, or parallel child-agent
wave. `wait` sleeps with bounded backoff until the node recovers or the timeout
expires. Tools with their own admission, such as the browser provisioner, keep
their gate. Nothing here stops processes or mutates host state.

Exit codes: 0 when status is `ok` (or `wait` recovered), 1 when pressure
remains or `wait` timed out, 2 for invalid usage.

Examples:
    bbh scripts/memory_guard.py check
    bbh scripts/memory_guard.py wait --timeout-seconds 300
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

PROC_MEMINFO = Path("/proc/meminfo")
MEMORY_PRESSURE = Path("/proc/pressure/memory")

# Aligned with browser_provisioner.py admission thresholds: a new browser is
# refused below 2048 MiB available RAM, and depleted swap is covered by ample
# available RAM under healthy PSI. The soft gate keeps headroom for processes
# already starting before that hard floor; a host with no/negligible total swap
# is not gated on free swap.
SOFT_RAM_AVAILABLE_MIB = 4096
HARD_RAM_AVAILABLE_MIB = 2048
MIN_SWAP_FREE_MIB = 512
SOFT_PSI_SOME_AVG10 = 10.0
SOFT_PSI_FULL_AVG10 = 1.0
HARD_PSI_SOME_AVG10 = 50.0
HARD_PSI_FULL_AVG10 = 10.0
RETRY_AFTER_SOFT_SECONDS = 30
RETRY_AFTER_HARD_SECONDS = 60


def read_meminfo(path: Path = PROC_MEMINFO) -> tuple[int | None, int | None, int | None]:
    """Return (MemAvailable, SwapFree, SwapTotal) MiB, or Nones if unreadable."""
    try:
        fields: dict[str, int] = {}
        for line in path.read_text().splitlines():
            key, value = line.split(":", 1)
            fields[key] = int(value.strip().split()[0]) // 1024
        return fields.get("MemAvailable"), fields.get("SwapFree"), fields.get("SwapTotal")
    except (OSError, ValueError, IndexError):
        return None, None, None


def read_pressure(path: Path = MEMORY_PRESSURE) -> dict[str, float] | None:
    """Return memory PSI some/full avg10 averages, or None when unavailable."""
    try:
        fields: dict[str, float] = {}
        for line in path.read_text().splitlines():
            kind, *pairs = line.split()
            fields[kind] = float(dict(pair.split("=", 1) for pair in pairs)["avg10"])
        return {"some_avg10": fields["some"], "full_avg10": fields["full"]}
    except (OSError, ValueError, KeyError):
        return None


def classify(
    mem_available_mib: int | None,
    swap_free_mib: int | None,
    pressure: dict[str, float] | None,
    swap_total_mib: int | None = None,
) -> dict[str, Any]:
    """Classify node headroom as ok, soft, or hard with stable reasons."""
    reasons: list[str] = []
    hard = False
    soft = False
    if mem_available_mib is None:
        hard = True
        reasons.append("memory-unreadable")
    elif mem_available_mib < HARD_RAM_AVAILABLE_MIB:
        hard = True
        reasons.append("ram-available-below-2048-mib")
    elif mem_available_mib < SOFT_RAM_AVAILABLE_MIB:
        soft = True
        reasons.append("ram-available-below-4096-mib")
    if swap_free_mib is not None and swap_free_mib < MIN_SWAP_FREE_MIB:
        has_swap_capacity = swap_total_mib is None or swap_total_mib >= MIN_SWAP_FREE_MIB
        if has_swap_capacity:
            shortfall = MIN_SWAP_FREE_MIB - swap_free_mib
            if pressure is None:
                soft = True
                reasons.append("swap-free-below-512-mib-pressure-unknown")
            elif (pressure["some_avg10"] > SOFT_PSI_SOME_AVG10
                  or pressure["full_avg10"] > SOFT_PSI_FULL_AVG10):
                soft = True
                reasons.append("swap-free-below-512-mib-memory-pressure")
            elif (mem_available_mib is not None
                  and mem_available_mib < HARD_RAM_AVAILABLE_MIB + shortfall):
                soft = True
                reasons.append("swap-free-below-512-mib-ram-cannot-cover-shortfall")
    if pressure is not None:
        some = pressure["some_avg10"]
        full = pressure["full_avg10"]
        if some > HARD_PSI_SOME_AVG10:
            hard = True
            reasons.append("psi-some-high")
        if full > HARD_PSI_FULL_AVG10:
            hard = True
            reasons.append("psi-full-high")
        if not hard:
            if some > SOFT_PSI_SOME_AVG10:
                soft = True
                reasons.append("psi-some-elevated")
            if full > SOFT_PSI_FULL_AVG10:
                soft = True
                reasons.append("psi-full-elevated")
    status = "hard" if hard else "soft" if soft else "ok"
    if status == "ok":
        retry_after = 0
        actions: list[str] = []
    else:
        retry_after = RETRY_AFTER_HARD_SECONDS if status == "hard" else RETRY_AFTER_SOFT_SECONDS
        actions = [
            "stop starting the new unguarded intensive run",
            "clean up finished resources you own or clearly orphaned legacy "
            "items through their owning command; keep actively used services",
            "wait for recovery with `bbh scripts/memory_guard.py wait "
            "--timeout-seconds 300` before retrying",
        ]
    return {
        "status": status,
        "mem_available_mib": mem_available_mib,
        "swap_free_mib": swap_free_mib,
        "swap_total_mib": swap_total_mib,
        "memory_pressure": pressure,
        "reasons": reasons,
        "retry_after_seconds": retry_after,
        "actions": actions,
    }


def check(
    *,
    meminfo_path: Path = PROC_MEMINFO,
    pressure_path: Path = MEMORY_PRESSURE,
) -> dict[str, Any]:
    """Read host memory signals once and classify headroom."""
    available, swap_free, swap_total = read_meminfo(meminfo_path)
    return classify(available, swap_free, read_pressure(pressure_path), swap_total)


def wait_for_ok(
    timeout_seconds: int,
    poll_seconds: int,
    *,
    check_fn: Callable[[], dict[str, Any]] = check,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Poll until ok or timeout, backing off by the reported retry interval."""
    start = monotonic()
    deadline = start + max(0, timeout_seconds)
    attempts = 0
    while True:
        attempts += 1
        result = check_fn()
        now = monotonic()
        result["attempts"] = attempts
        result["waited_seconds"] = int(max(0.0, now - start))
        if result["status"] == "ok":
            result["timed_out"] = False
            return result
        remaining = deadline - now
        if remaining <= 0:
            result["timed_out"] = True
            return result
        delay = min(max(poll_seconds, result["retry_after_seconds"]), remaining)
        sleep(delay)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only host memory pressure guard for BBH agents.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Report current host memory headroom as JSON.")
    waiter = sub.add_parser("wait", help="Back off until headroom is ok or the timeout expires.")
    waiter.add_argument("--timeout-seconds", type=int, default=120,
                        help="Maximum time to wait for recovery (default 120).")
    waiter.add_argument("--poll-seconds", type=int, default=15,
                        help="Minimum sleep between checks (default 15); status retry delays still apply.")
    args = parser.parse_args(argv)

    if args.command == "check":
        result = check()
    else:
        if args.timeout_seconds < 0:
            parser.error("--timeout-seconds must be zero or positive")
        if args.poll_seconds < 1:
            parser.error("--poll-seconds must be at least 1")
        result = wait_for_ok(args.timeout_seconds, args.poll_seconds)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
