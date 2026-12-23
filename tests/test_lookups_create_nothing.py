"""Asking about a program that isn't there says so and leaves no folder behind."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "command",
    [
        ["agents/bounty_notes.py", "search", "ghostprog", "--lane", "web", "--text", "x"],
        ["agents/report_checker.py", "ghostprog", "--all"],
        ["scripts/surface_index.py", "query", "--program", "ghostprog", "--lane", "web"],
        ["scripts/surface_index.py", "brief", "--program", "ghostprog", "--lane", "web"],
    ],
    ids=lambda command: " ".join(command[:2]),
)
def test_a_mistyped_program_is_an_error_and_creates_nothing(command, tmp_path) -> None:
    environment = {key: value for key, value in os.environ.items() if key != "HARNESS_SHARED_BASE"}
    result = subprocess.run([sys.executable, *command], cwd=ROOT, text=True, capture_output=True, timeout=60, check=False,
                            env={**environment, "HOME": str(tmp_path), "PYTHONPATH": str(ROOT)})
    assert result.returncode in {1, 2}, result.stdout + result.stderr
    assert "ghostprog" in result.stderr or "no matching" in result.stderr
    assert not (tmp_path / "Shared").exists(), sorted(tmp_path.rglob("*"))[:5]
