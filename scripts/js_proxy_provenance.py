#!/usr/bin/env python3
"""Build offline JS chunk -> route provenance TSV from .mitm flow files."""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.js_proxy_provenance import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
