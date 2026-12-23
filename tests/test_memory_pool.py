"""Scripts share a memory pool: a big job slows down and finishes, a runaway is stopped alone."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import memory_limit

ROOT = Path(__file__).resolve().parents[1]
# A fresh group without a limit, like an agent's terminal: the test run itself may be in a limited one.
TERMINAL = ("systemd-run", "--user", "--scope", "--quiet")
BIG_JOB = """
import os
import memory_limit
parts = [bytearray(os.urandom(1 << 20)) for _ in range(250)]
total = sum(part[0] for part in parts)
group = memory_limit._group()
print("finished", int(open(group + "/memory.peak").read()) >> 20, group)
"""
RUNAWAY = "blocks = []\nwhile True: blocks.append(b'x' * (1 << 20))\n"
SHELL_RUNAWAY = "#!/bin/bash\ntail /dev/zero\n"  # keeps looking for a line end


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    (root / ".venv/bin").mkdir(parents=True)
    (root / ".venv/bin/python").symlink_to(sys.executable)
    for name in ("bbh", "bbh.py", "memory_limit.py"):
        shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
    for name, code in (("big.py", BIG_JOB), ("runaway.py", RUNAWAY), ("runaway.sh", SHELL_RUNAWAY)):
        (root / "scripts" / name).write_text(code, encoding="utf-8")
        (root / "scripts" / name).chmod(0o755)
    return root


def in_terminal(checkout: Path, command: str, limit: str = "200", **environment: str):
    if subprocess.run([*TERMINAL, "true"], capture_output=True, check=False).returncode:
        pytest.skip("this machine can't start user groups")
    return subprocess.run([*TERMINAL, "bash", "-c", command], cwd=checkout, text=True, capture_output=True, timeout=60,
                          check=False, env={**os.environ, "BBH_MEMORY_LIMIT_MB": limit, **environment})


def test_a_job_over_its_ram_budget_finishes_inside_it(checkout: Path) -> None:
    result = in_terminal(checkout, "scripts/bbh scripts/big.py")
    assert result.returncode == 0, result.stderr
    finished, peak, group = result.stdout.split()
    assert finished == "finished" and int(peak) <= 200 and "/bbh.slice/bbh-big.py-" in group


@pytest.mark.parametrize("script", ["runaway.py", "runaway.sh"])
def test_a_runaway_is_stopped_and_the_terminal_that_started_it_goes_on(checkout: Path, script: str) -> None:
    result = in_terminal(checkout, f"scripts/bbh scripts/{script}; echo stopped with $?; "
                                   "cat /sys/fs/cgroup$(sed -n s/^0:://p /proc/self/cgroup)/memory.events")
    assert result.returncode == 0 and "stopped with 0" not in result.stdout, result.stdout + result.stderr
    # The kill must not count in the terminal's own group: that is what ends every session.
    assert "oom_kill 0" in result.stdout.splitlines()


def test_zero_gives_the_whole_pool_but_not_the_whole_machine(checkout: Path) -> None:
    result = in_terminal(checkout, "scripts/bbh scripts/memory_limit.py show", limit="0")
    assert "this script: the whole pool" in result.stdout, result.stdout + result.stderr


def test_without_groups_the_plain_limit_still_holds(checkout: Path) -> None:
    result = in_terminal(checkout, "DBUS_SESSION_BUS_ADDRESS=unix:path=/nowhere XDG_RUNTIME_DIR=/nowhere "
                                   "scripts/bbh scripts/memory_limit.py show")
    if "whole pool" in result.stdout or "then it's stopped" in result.stdout:
        pytest.fail(result.stdout)
    assert result.returncode == 0 and "memory limit: 200 MB for this process" in result.stdout
    assert "no group of its own; " in result.stdout


def test_a_script_leaves_its_limited_terminal_pane_for_the_pool(checkout: Path) -> None:
    pane = "systemd-run --user --scope --quiet --slice=agent-panes.slice -p MemoryMax=900M"
    result = in_terminal(checkout, f"{pane} scripts/bbh scripts/big.py")
    assert result.returncode == 0 and "/bbh.slice/bbh-big.py-" in result.stdout, result.stdout + result.stderr


def test_a_service_and_a_limited_group_keep_their_own(monkeypatch) -> None:
    monkeypatch.setattr(memory_limit, "_group", lambda: "/group")
    monkeypatch.setattr(memory_limit, "_read", lambda path: "1000" if path == "/group/memory.max" else "")
    assert "already has a limit" in memory_limit.join_pool("x")
    monkeypatch.setattr(memory_limit, "_read", lambda path: "max")
    monkeypatch.setenv("SYSTEMD_EXEC_PID", str(os.getppid()))
    assert "service" in memory_limit.join_pool("x")


def test_a_new_script_waits_for_room_and_says_so(monkeypatch, capsys) -> None:
    used = iter([10**6, 10**6, 10**6, 10**6, 0])
    monkeypatch.setattr(memory_limit, "pool_used_mb", lambda: next(used))
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    memory_limit._wait_for_room()
    assert "waiting up to 60 seconds" in capsys.readouterr().err and next(used, "all read") == "all read"


def test_waiting_ends_so_a_stuck_script_blocks_nobody(monkeypatch) -> None:
    clock = iter([0, 30, 61])
    monkeypatch.setattr(memory_limit, "pool_used_mb", lambda: 10**6)
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    monkeypatch.setattr("time.monotonic", lambda: next(clock))
    memory_limit._wait_for_room()


def test_big_users_are_named_and_listed(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert memory_limit.report() == 0 and "no script has gone over" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["agents/greedy.py"])
    memory_limit._note_peak()
    assert capsys.readouterr().err == ""  # a normal script says nothing
    monkeypatch.setattr(memory_limit, "WORTH_NOTING_MB", 1)
    memory_limit._note_peak()
    assert "greedy.py held" in capsys.readouterr().err
    with open(memory_limit._peaks_file(), "a", encoding="utf-8") as handle:
        handle.write("half a line")
    assert memory_limit.report() == 0
    shown = capsys.readouterr()
    assert "greedy.py" in shown.out and "1 damaged" in shown.err
