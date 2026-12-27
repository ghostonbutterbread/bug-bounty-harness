"""The message listener census must not report a clean zero over files it never read."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "skills/xss/scripts/msglisteners.js"


def _run(folder: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", str(SCRIPT), str(folder)], capture_output=True, text=True, env={**os.environ, **env})


@pytest.fixture(autouse=True)
def babel(tmp_path_factory) -> None:
    if not shutil.which("node"):
        pytest.skip("needs node")
    probe = tmp_path_factory.mktemp("probe")
    (probe / "a.js").write_text("1")
    if "Babel is not installed" in _run(probe).stderr:
        pytest.skip("needs a global webcrack")


def test_folder_without_readable_js_is_not_measured(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "app.txt").write_text('window.addEventListener("message", e => eval(e.data))')
    result = _run(tmp_path)
    assert result.returncode == 1
    assert "NOT MEASURED" in result.stdout and "NOT gated (0)" not in result.stdout


def test_scripts_in_nested_folders_are_read(tmp_path: Path) -> None:
    (tmp_path / "chunks" / "late").mkdir(parents=True)
    (tmp_path / "chunks" / "late" / "app.mjs").write_text('window.addEventListener("message", e => eval(e.data))')
    result = _run(tmp_path)
    assert result.returncode == 0
    assert "NOT gated (1)" in result.stdout and "chunks/late/app.mjs" in result.stdout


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


@pytest.mark.parametrize("code", [
    "window.addEventListener(`message`, e => go(e.data))",
    "const kind = `message`; window.addEventListener(kind, e => go(e.data))",
    "addEventListener('message', e => go(e.data))",
    "window?.addEventListener('message', e => go(e.data))",
    "onmessage = e => go(e.data)",
])
def test_every_way_a_bundle_writes_a_window_listener_is_seen(tmp_path: Path, code: str) -> None:
    (tmp_path / "app.js").write_text(code)
    assert "NOT gated (1)" in _run(tmp_path).stdout


def test_a_local_function_with_the_same_name_is_not_a_listener(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("function addEventListener(a, b) {} addEventListener('message', e => go(e.data))")
    assert "NOT gated (0)" in _run(tmp_path).stdout


def test_without_babel_it_says_so_and_names_no_home_directory(tmp_path: Path) -> None:
    (tmp_path / "npm").write_text("#!/bin/sh\necho /nonexistent\n")
    (tmp_path / "npm").chmod(0o755)
    result = _run(tmp_path, PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}", NODE_PATH="")
    assert result.returncode == 1 and "NOT MEASURED: Babel is not installed" in result.stderr
    assert "/home/" not in SCRIPT.read_text()
