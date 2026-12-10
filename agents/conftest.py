"""Shared fixtures for the agents/ test suite."""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def short_socket_dir():
    """Return a private (0700) directory under /tmp for AF_UNIX socket paths.

    Linux caps a socket path at 108 bytes. pytest's tmp_path sits under the
    caller's TMPDIR, and a long mandated scratch root pushes it past that cap,
    so tests must not bind sockets there.
    """
    path = Path(tempfile.mkdtemp(prefix="bbh-sock-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
