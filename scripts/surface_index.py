#!/usr/bin/env python3
"""Build and query the derived, read-only Surface Index for a BBH lane."""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.surface_index.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
