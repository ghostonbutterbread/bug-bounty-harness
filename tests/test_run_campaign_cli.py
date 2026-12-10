"""Offline checks for the legacy campaign CLI; no network or program data are used."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
# A None entry makes `import bac_checks` raise ModuleNotFoundError even when a
# copy happens to be installed, so these checks do not depend on the host.
BLOCK_BAC_CHECKS = "import sys; sys.modules['bac_checks'] = None; "


def test_campaign_cli_starts_without_the_external_bac_catalog():
    code = BLOCK_BAC_CHECKS + (
        "import runpy; sys.argv = ['run_campaign.py', '--help']; "
        f"runpy.run_path({str(ROOT / 'run_campaign.py')!r}, run_name='__main__')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, text=True, capture_output=True,
        env={**os.environ, "PYTHONPATH": str(ROOT)}, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "{init,status,run,report,list}" in result.stdout


def test_initializer_explains_the_missing_bac_catalog(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "bac_checks", None)
    import run_campaign

    saved = []
    state = SimpleNamespace(save=lambda *args: saved.append(args))
    status = run_campaign.run_initializer(
        SimpleNamespace(campaign="demo"), {"target": "https://example.test"}, state
    )

    out = capsys.readouterr().out
    assert status == 1
    assert "bac_checks.py is not installed" in out
    assert "run --agent fuzz" in out
    assert saved == []
