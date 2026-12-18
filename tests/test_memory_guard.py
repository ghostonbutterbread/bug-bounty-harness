"""Offline tests for the read-only host memory pressure guard CLI."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "memory_guard.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("memory_guard", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


mg = _load_module()
HEALTHY = {"some_avg10": 0.0, "full_avg10": 0.0}


def _soft_pressure() -> dict:
    return mg.classify(3072, 4096, HEALTHY)


def _hard_pressure() -> dict:
    return mg.classify(1500, 4096, HEALTHY)


def _ok_pressure() -> dict:
    return mg.classify(8192, 4096, HEALTHY)


def test_meminfo_and_psi_parsing(tmp_path: Path) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal:       20480000 kB\n"
        "MemAvailable:    8388608 kB\n"
        "SwapTotal:      12582908 kB\n"
        "SwapFree:        4194304 kB\n",
        encoding="utf-8",
    )
    assert mg.read_meminfo(meminfo) == (8192, 4096, 12287)
    assert mg.read_meminfo(tmp_path / "missing") == (None, None, None)

    pressure = tmp_path / "memory"
    pressure.write_text(
        "some avg10=1.50 avg60=0.20 avg300=0.00 total=10\n"
        "full avg10=0.25 avg60=0.00 avg300=0.00 total=5\n",
        encoding="utf-8",
    )
    assert mg.read_pressure(pressure) == {"some_avg10": 1.5, "full_avg10": 0.25}
    pressure.write_text("some avg10=1.50 avg60=0.20 avg300=0.00 total=10\n", encoding="utf-8")
    assert mg.read_pressure(pressure) is None
    pressure.write_text("garbage\n", encoding="utf-8")
    assert mg.read_pressure(pressure) is None
    assert mg.read_pressure(tmp_path / "missing") is None


def test_classify_healthy_has_no_pressure_actions() -> None:
    result = mg.classify(8192, 4096, HEALTHY, 4096)
    assert result["status"] == "ok"
    assert result["reasons"] == []
    assert result["retry_after_seconds"] == 0
    assert result["actions"] == []


def test_classify_soft_and_hard_ram() -> None:
    soft = mg.classify(3072, 4096, HEALTHY, 4096)
    assert soft["status"] == "soft"
    assert soft["reasons"] == ["ram-available-below-4096-mib"]
    assert soft["retry_after_seconds"] == 30
    assert soft["actions"]

    hard = mg.classify(1500, 4096, HEALTHY, 4096)
    assert hard["status"] == "hard"
    assert hard["reasons"] == ["ram-available-below-2048-mib"]
    assert hard["retry_after_seconds"] == 60


def test_classify_swap_and_psi_thresholds() -> None:
    swap_healthy = {"some_avg10": 0.0, "full_avg10": 0.0}
    swap = mg.classify(8192, 100, {"some_avg10": 12.0, "full_avg10": 0.0}, 4096)
    assert swap["status"] == "soft"
    assert "swap-free-below-512-mib-memory-pressure" in swap["reasons"]

    no_swap_host = mg.classify(8192, 0, swap_healthy, 0)
    assert no_swap_host["status"] == "ok"
    assert no_swap_host["reasons"] == []

    covered_cold_swap = mg.classify(8192, 70, HEALTHY, 12288)
    assert covered_cold_swap["status"] == "ok"
    assert covered_cold_swap["reasons"] == []

    unknown_pressure_swap = mg.classify(8192, 100, None, 4096)
    assert unknown_pressure_swap["status"] == "soft"
    assert "swap-free-below-512-mib-pressure-unknown" in unknown_pressure_swap["reasons"]

    shortfall_swap = mg.classify(2300, 100, HEALTHY, 4096)
    assert shortfall_swap["status"] == "soft"
    assert "swap-free-below-512-mib-ram-cannot-cover-shortfall" in shortfall_swap["reasons"]

    psi_boundary = mg.classify(8192, 4096, {"some_avg10": 10.0, "full_avg10": 1.0}, 4096)
    assert psi_boundary["status"] == "ok"

    psi_soft = mg.classify(8192, 4096, {"some_avg10": 10.01, "full_avg10": 0.0}, 4096)
    assert psi_soft["status"] == "soft"
    assert psi_soft["reasons"] == ["psi-some-elevated"]

    psi_full = mg.classify(8192, 4096, {"some_avg10": 0.0, "full_avg10": 1.01}, 4096)
    assert psi_full["status"] == "soft"
    assert psi_full["reasons"] == ["psi-full-elevated"]

    psi_hard = mg.classify(8192, 4096, {"some_avg10": 50.01, "full_avg10": 0.0}, 4096)
    assert psi_hard["status"] == "hard"
    assert psi_hard["reasons"] == ["psi-some-high"]

    psi_hard_full = mg.classify(8192, 4096, {"some_avg10": 0.0, "full_avg10": 10.01}, 4096)
    assert psi_hard_full["status"] == "hard"
    assert psi_hard_full["reasons"] == ["psi-full-high"]

    assert mg.classify(8192, 4096, None, 4096)["status"] == "ok"


def test_classify_unreadable_memory_fails_closed() -> None:
    result = mg.classify(None, None, None, None)
    assert result["status"] == "hard"
    assert result["reasons"] == ["memory-unreadable"]


def test_wait_backs_off_and_recovers() -> None:
    clock = {"now": 0.0, "sleeps": []}

    def monotonic() -> float:
        return clock["now"]

    def sleep(delay: float) -> None:
        clock["sleeps"].append(delay)
        clock["now"] += delay

    sequence = iter([_soft_pressure(), _soft_pressure(), _ok_pressure()])
    result = mg.wait_for_ok(
        300, 15,
        check_fn=lambda: dict(next(sequence)),
        sleep=sleep,
        monotonic=monotonic,
    )
    assert result["status"] == "ok"
    assert result["attempts"] == 3
    assert result["timed_out"] is False
    assert result["waited_seconds"] == 60
    assert clock["sleeps"] == [30, 30]


def test_wait_times_out_without_exceeding_deadline() -> None:
    clock = {"now": 0.0, "sleeps": []}

    def monotonic() -> float:
        return clock["now"]

    def sleep(delay: float) -> None:
        clock["sleeps"].append(delay)
        clock["now"] += delay

    result = mg.wait_for_ok(
        90, 15,
        check_fn=_hard_pressure,
        sleep=sleep,
        monotonic=monotonic,
    )
    assert result["status"] == "hard"
    assert result["attempts"] == 3
    assert result["timed_out"] is True
    assert result["waited_seconds"] == 90
    assert clock["sleeps"] == [60, 30]


def test_cli_check_reports_consistent_status_and_exit_code() -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "check"], capture_output=True, text=True, check=False)
    assert proc.returncode in (0, 1), proc.stderr
    data = json.loads(proc.stdout)
    assert data["status"] in {"ok", "soft", "hard"}
    assert proc.returncode == (0 if data["status"] == "ok" else 1)
    for key in ("mem_available_mib", "swap_free_mib", "swap_total_mib", "memory_pressure",
                "reasons", "retry_after_seconds", "actions"):
        assert key in data


def test_wait_caps_delay_by_remaining_timeout() -> None:
    clock = {"now": 0.0, "sleeps": []}

    def monotonic() -> float:
        return clock["now"]

    def sleep(delay: float) -> None:
        clock["sleeps"].append(delay)
        clock["now"] += delay

    result = mg.wait_for_ok(
        25, 30,
        check_fn=_hard_pressure,
        sleep=sleep,
        monotonic=monotonic,
    )
    assert result["timed_out"] is True
    assert result["attempts"] == 2
    assert clock["sleeps"] == [25]


def test_cli_wait_zero_timeout_returns_current_status() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "wait", "--timeout-seconds", "0"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode in (0, 1), proc.stderr
    data = json.loads(proc.stdout)
    assert data["status"] in {"ok", "soft", "hard"}
    assert data["timed_out"] == (data["status"] != "ok")
    assert proc.returncode == (0 if data["status"] == "ok" else 1)


def test_cli_rejects_invalid_wait_options() -> None:
    for args in (["--timeout-seconds", "-1"], ["--poll-seconds", "0"]):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "wait", *args],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 2
