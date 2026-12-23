"""The message listener census must not report a clean zero over files it never read."""

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "skills/xss/scripts/msglisteners.js"
BABEL = Path("/home/ryushe/.npm-global/lib/node_modules/webcrack/node_modules/@babel/parser")
pytestmark = pytest.mark.skipif(not shutil.which("node") or not BABEL.exists(), reason="needs node and webcrack's babel")


def _run(folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", str(SCRIPT), str(folder)], capture_output=True, text=True)


def test_folder_without_readable_js_is_not_measured(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "app.js").write_text('window.addEventListener("message", e => eval(e.data))')
    result = _run(tmp_path)
    assert result.returncode == 1
    assert "NOT MEASURED" in result.stdout and "NOT gated (0)" not in result.stdout


def test_missing_folder_is_not_measured(tmp_path: Path) -> None:
    result = _run(tmp_path / "nope")
    assert result.returncode == 1 and "NOT MEASURED" in result.stderr


def test_file_that_will_not_parse_makes_the_census_incomplete(tmp_path: Path) -> None:
    (tmp_path / "good.js").write_text('window.onmessage = e => { eval(e.data) }')
    (tmp_path / "bad.js").write_text("function ( { ] = = nope")
    result = _run(tmp_path)
    assert result.returncode == 3
    assert "INCOMPLETE: 1 of 2 files" in result.stdout and "NOT gated (1)" in result.stdout


def test_gated_and_ungated_listeners_are_told_apart(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'window.addEventListener("message", e => { if (e.origin !== "https://a.test") return; go(e.data) });'
        'const kind = "message"; window.addEventListener(kind, e => go(e.data));'
        'const c = new BroadcastChannel("x"); c.onmessage = e => go(e.data);'
    )
    result = _run(tmp_path)
    assert result.returncode == 0
    assert "NOT gated (1)" in result.stdout and "addEventListener(VAR) | window/ungated" in result.stdout
