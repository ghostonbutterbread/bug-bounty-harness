"""The HARNESS_SHARED_BASE contract must mean one thing across the harness.

``bounty_core`` is a pinned library that reads no environment: ``resolve_storage()``
takes an explicit root. The variable is documented in this repository's README,
so ``agents/storage_resolver.py`` resolves it and passes it down. Before that,
``resolve_storage()`` ignored the variable while ``agents/recon/bus.py``,
``agents/live_map.py`` and ``agents/hybrid_runner.py`` honoured it -- they agreed
only because nothing set it. These tests pin both halves to the same root.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def _run(code: str, shared_base: str | None = None) -> str:
    env = {k: v for k, v in os.environ.items() if k != "HARNESS_SHARED_BASE"}
    if shared_base is not None:
        env["HARNESS_SHARED_BASE"] = shared_base
    proc = subprocess.run(
        [PY, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


BOTH_ROOTS = (
    "import sys; sys.path.insert(0, '.')\n"
    "from agents.storage_resolver import shared_base\n"
    "from agents.recon.bus import SHARED_BASE\n"
    "print(shared_base()); print(SHARED_BASE)\n"
)


def test_unset_resolves_to_the_documented_portable_default():
    facade, bus = _run(BOTH_ROOTS).splitlines()
    assert facade == bus
    assert facade == str(Path("~/Shared/web_bounty").expanduser())


def test_a_configured_root_moves_both_halves_together():
    facade, bus = _run(BOTH_ROOTS, shared_base="/tmp/bbh-contract/web_bounty").splitlines()
    assert facade == bus == "/tmp/bbh-contract/web_bounty"


LANE = (
    "import sys; sys.path.insert(0, '.')\n"
    "from agents.storage_resolver import resolve\n"
    "print(resolve({program!r}, lane={lane!r}).lane_root)\n"
)


def test_a_root_that_already_names_its_family_is_not_doubled():
    """The variable's documented default includes the family; resolve_storage
    appends it. Stripping must happen once, not never and not twice."""
    got = _run(LANE.format(program="example", lane="web"),
               shared_base="/tmp/bbh-contract/web_bounty")
    assert got == "/tmp/bbh-contract/web_bounty/example/web"
    assert "web_bounty/web_bounty" not in got


def test_a_root_without_a_family_segment_lands_in_the_same_place():
    got = _run(LANE.format(program="example", lane="web"), shared_base="/tmp/bbh-contract")
    assert got == "/tmp/bbh-contract/web_bounty/example/web"


def test_a_non_web_family_is_not_trapped_under_the_web_default():
    """HARNESS_SHARED_BASE defaults to a web_bounty root; a binaries lane must
    still resolve under binaries, not under web_bounty/binaries."""
    got = _run(LANE.format(program="canva", lane="exe"),
               shared_base="/tmp/bbh-contract/web_bounty")
    assert got == "/tmp/bbh-contract/binaries/canva/exe"


def test_cli_prints_one_concrete_absolute_path():
    """Guidance cites this command instead of a machine-specific literal, so it
    has to emit a real path an agent can act on."""
    out = _run(
        "import sys; sys.path.insert(0, '.')\n"
        "from agents.storage_resolver import _main\n"
        "_main(['example', '--lane', 'web', '--key', 'canonical_root'])\n",
        shared_base="/tmp/bbh-contract/web_bounty",
    )
    assert out == "/tmp/bbh-contract/web_bounty/example/web"
    assert Path(out).is_absolute()
