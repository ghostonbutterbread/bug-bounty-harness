"""Temp-directory setup shared by the agents/, tests/ and skills/ suites."""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from scripts import memory_limit

_RELOCATED_FROM = pytest.StashKey[Path]()


def _replaceable_by_others(directory: Path) -> bool:
    """Whether another account could swap out a component of this path.

    Mirrors the ancestor rule the capture, proxy-store and site-contract code
    enforces: root or we own each component, and none is group/world writable
    unless it is sticky or sits below a directory only we can enter.
    """
    for component in (*reversed(directory.parents), directory):
        info = component.stat()
        if info.st_uid not in (0, os.geteuid()):
            return True
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            return True
        if info.st_uid == os.geteuid() and not info.st_mode & 0o077:
            return False
    return False


def pytest_configure(config: pytest.Config) -> None:
    """Keep test scratch where the product's path checks accept it.

    A shared TMPDIR such as a 0775 scratch root (what umask 0002 creates) makes
    those checks refuse every fixture path, so the tests would report the
    caller's directory rather than the code. pytest's and tempfile's own 0700
    directories cannot help: the writable ancestor above them is the problem.
    """
    os.environ["BBH_JS_TIDY"] = "off"  # no test may start moving files in the real Shared
    memory_limit.join_pool("pytest")
    memory_limit.apply()  # one runaway test must not take the machine down
    requested = Path(tempfile.gettempdir())
    if _replaceable_by_others(requested):
        os.environ["TMPDIR"] = tempfile.tempdir = "/tmp"
        config.stash[_RELOCATED_FROM] = requested
    # Test proxies must not queue with, or leave notices for, the real ones.
    os.environ["BBH_QUEUE_DIR"] = tempfile.mkdtemp(prefix="bbh-queue-test-")


def pytest_unconfigure(config: pytest.Config) -> None:
    shutil.rmtree(os.environ.pop("BBH_QUEUE_DIR", ""), ignore_errors=True)


def pytest_report_header(config: pytest.Config) -> str | None:
    requested = config.stash.get(_RELOCATED_FROM, None)
    if requested is not None:
        return f"tmpdir: /tmp (another account could replace paths under {requested})"
    return None
