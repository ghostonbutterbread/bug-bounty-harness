"""Bare `pytest` from the repository root must collect without PYTHONPATH."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_bare_pytest_collects_package_imports_and_skips_root_modules():
    # -P keeps the cwd off sys.path, as the `pytest` console script does.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, "-P", "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
         "tests/test_append_attempt_cli.py", "test_catalog.py"],
        cwd=ROOT, env=env, text=True, capture_output=True, check=False,
    )
    assert result.returncode in (0, 5), result.stdout + result.stderr
    assert "No module named" not in result.stdout + result.stderr
    assert "tests/test_append_attempt_cli.py::" in result.stdout
