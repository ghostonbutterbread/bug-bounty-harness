"""Bare `pytest` from the repository root must collect without PYTHONPATH."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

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


@pytest.mark.parametrize("mode, relocated", [(0o775, True), (0o700, False)])
def test_scratch_moves_only_when_others_could_replace_it(mode, relocated):
    # Directly under /tmp: tmp_path is already private, which would hide a 0775 child.
    with tempfile.TemporaryDirectory(prefix="bbh-tmpdir-", dir="/tmp") as scratch:
        os.chmod(scratch, mode)
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "no:cacheprovider",
             "agents/test_proxy_store.py::test_connect_creates_and_repairs_private_default_store"],
            cwd=ROOT, env={**os.environ, "TMPDIR": scratch}, text=True, capture_output=True, check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert (os.listdir(scratch) == []) is relocated
        assert ("tmpdir: /tmp" in result.stdout) is relocated
