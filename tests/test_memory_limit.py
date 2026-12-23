"""One runaway script stops at its memory limit; the rest of the machine keeps running."""

from __future__ import annotations

import os
import re
import resource
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "memory_limit.py"
BALLOON = "blocks = []\nwhile len(blocks) < 60: blocks.append(bytearray(10_000_000))\nprint('no limit')"


def run(*command: object, limit: str | None = None, **options) -> subprocess.CompletedProcess[str]:
    environment = {key: value for key, value in os.environ.items() if key != "BBH_MEMORY_LIMIT_MB"}
    if limit is not None:
        environment["BBH_MEMORY_LIMIT_MB"] = limit
    return subprocess.run([str(part) for part in command], env=environment, text=True, capture_output=True,
                          timeout=60, check=False, **options)


def soft_limit_after(code: str, limit: str | None = None) -> int:
    """The limit in MB after `code` ran with memory_limit imported as m, or -1 for none."""
    result = run(sys.executable, "-I", "-S", "-c",
                 f"import resource, sys; sys.path.insert(0, {str(ROOT / 'scripts')!r}); import memory_limit as m; m.in_pool = lambda: False\n"
                 f"{code}\nsoft = resource.getrlimit(resource.RLIMIT_DATA)[0]\nprint(soft >> 20 if soft >= 0 else -1)",
                 limit=limit)
    assert result.returncode == 0, result.stderr
    return int(result.stdout.split()[-1])


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A checkout with its own environment where the limit is installed."""
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, root / "scripts")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(root / ".venv")], check=True)
    installed = run(root / ".venv/bin/python", root / "scripts/memory_limit.py", "install")
    assert installed.returncode == 0, installed.stderr
    return root


def test_this_test_run_is_limited_itself() -> None:
    assert resource.getrlimit(resource.RLIMIT_DATA)[0] != resource.RLIM_INFINITY


def test_a_ballooning_script_ends_and_says_why(checkout: Path) -> None:
    result = run(checkout / ".venv/bin/python", "-c", BALLOON, limit="300")
    assert result.returncode == 1 and "no limit" not in result.stdout
    assert "MemoryError" in result.stderr
    assert re.search(r"reached BBH's limit of \d+ MB", result.stderr) and "incomplete" in result.stderr


def test_the_reason_is_given_once_when_startup_runs_twice(checkout: Path) -> None:
    [startup] = (checkout / ".venv").glob("lib/*/site-packages/bbh_memory_limit.pth")
    startup.write_text(startup.read_text(encoding="utf-8") * 2, encoding="utf-8")
    result = run(checkout / ".venv/bin/python", "-c", BALLOON, limit="300")
    assert result.stderr.count("reached BBH's limit") == 1


def test_a_file_that_never_ends_stops_at_the_limit(checkout: Path) -> None:
    """What took the machine down twice: a reader waiting for a line end that never comes."""
    result = run(checkout / ".venv/bin/python", "-c", "for line in open('/dev/zero'): pass", limit="300")
    assert result.returncode == 1 and "reached BBH's limit" in result.stderr


def test_a_worktree_that_links_the_environment_is_limited_too(checkout: Path, tmp_path: Path) -> None:
    (tmp_path / "worktree").mkdir()
    (tmp_path / "worktree/.venv").symlink_to(checkout / ".venv")
    result = run(tmp_path / "worktree/.venv/bin/python", "-c", BALLOON, limit="300")
    assert result.returncode == 1 and "reached BBH's limit" in result.stderr


def test_other_errors_look_as_before_and_a_missing_file_breaks_nothing(checkout: Path) -> None:
    result = run(checkout / ".venv/bin/python", "-c", "raise ValueError('x')")
    assert result.returncode == 1 and "ValueError: x" in result.stderr and "memory limit" not in result.stderr
    (checkout / "scripts/memory_limit.py").unlink()
    result = run(checkout / ".venv/bin/python", "-c", "print('fine')")
    assert (result.returncode, result.stdout, result.stderr) == (0, "fine\n", "")


def test_bbh_limits_what_it_starts() -> None:
    code = ("import bbh\nbbh.load_sibling = lambda name: m\nm.join_pool = lambda name: ''\nclass Started(Exception): pass\ndef started(*_): raise Started\nbbh.os.execvpe = started\n"
            "try: bbh.main(['scripts/memory_guard.py', 'check'])\nexcept Started: pass")
    assert soft_limit_after(code, limit="700") == 700


def test_the_setting_wins_and_a_stricter_caller_stays() -> None:
    strict = "resource.setrlimit(resource.RLIMIT_DATA, (500 << 20, -1)); m.apply()"
    assert soft_limit_after(strict) == 500
    assert soft_limit_after(strict, limit="900") == 900
    assert soft_limit_after(strict, limit="0") == -1
    assert soft_limit_after("resource.setrlimit(resource.RLIMIT_DATA, (-1, -1)); assert m.apply() == m.default_limit_mb()"
                            ) >= 2048
    assert soft_limit_after("m.apply()", limit="lots") > 0


def test_every_script_that_starts_claude_lifts_the_limit_for_it() -> None:
    starts_claude = re.compile(r"""\[\s*["']claude["'],\s*["']-|["'][^"'\n]*\bclaude (?:-p|--print)\b""")
    files = subprocess.run(["git", "ls-files", "*.py"], cwd=ROOT, text=True, capture_output=True, check=True).stdout
    launchers = {}
    for name in files.splitlines():
        text = (ROOT / name).read_text(encoding="utf-8", errors="replace")
        if not Path(name).name.startswith("test_") and starts_claude.search(text):
            launchers[name] = "lift_memory_limit" in text or "ulimit -Sd hard; claude" in text
    assert "threat_map.py" in launchers and "agents/hybrid_runner.py" in launchers
    assert [name for name, lifts in launchers.items() if not lifts] == []


def test_a_claude_session_started_by_a_script_is_not_limited() -> None:
    assert soft_limit_after("m.apply(); m.lift()", limit="700") == -1
