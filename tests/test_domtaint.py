"""domtaint: the selftest covers location and iframe flows, and a run that traced nothing says so."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "xss" / "scripts" / "domtaint.py"


@pytest.fixture(scope="module", autouse=True)
def chromium():
    sync_api = pytest.importorskip("playwright.sync_api")
    try:
        with sync_api.sync_playwright() as p:
            p.chromium.launch(headless=True, args=["--no-sandbox"]).close()
    except Exception as exc:
        pytest.skip(f"chromium unavailable: {exc}")


def _run(*args):
    return subprocess.run([sys.executable, "-P", str(SCRIPT), *args], capture_output=True, text=True, timeout=180)


def test_selftest_requires_location_and_iframe_flows():
    result = _run("selftest")
    assert result.returncode == 0, result.stderr
    for case in ("location.href", "location.assign", "location.replace", "location.assign(javascript:)",
                 "location.replace(#fragment)", "same-origin iframe innerHTML",
                 "decoy: constant navigation", "decoy: history.replaceState", "decoy: constant fragment"):
        assert f"OK  {case}: " in result.stderr


def test_scan_reports_a_hit_on_a_page_that_navigates_away(tmp_path):
    page = tmp_path / "redirect.html"
    page.write_text("<script>var n = new URLSearchParams(location.search).get('next');"
                    "if (n) location.href = 'gone.html?u=' + n</script>")
    (tmp_path / "gone.html").write_text("<p>gone</p>")
    out = tmp_path / "out.json"
    result = _run("scan", "--url", page.as_uri(), "--wait", "0.5", "--out", str(out))
    assert json.loads(out.read_text())["by_sink"] == {"location navigation": 1}, result.stderr


def test_scan_that_traced_nothing_is_not_a_clean_zero(tmp_path):
    out = tmp_path / "out.json"
    result = _run("scan", "--url", "http://127.0.0.1:9/", "--wait", "0", "--out", str(out))
    assert result.returncode == 1
    assert "NOT MEASURED - no page was traced" in result.stderr
    assert json.loads(out.read_text())["status"].startswith("NOT MEASURED")
