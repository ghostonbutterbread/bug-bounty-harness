"""app_version_check: a failed or weak check must never read as CURRENT."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "apk-testing" / "scripts" / "app_version_check.py"
spec = importlib.util.spec_from_file_location("app_version_check", SCRIPT)
check = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = check
spec.loader.exec_module(check)

DUMPSYS = """Packages:
    versionCode=29794486 minSdk=32 targetSdk=36
    versionName={version}
    lastUpdateTime={day} 11:07:34
    installerPackageName={installer}
Hidden system packages:
    versionCode=1 minSdk=32
    versionName=0.0.1
"""


def device(version="2.385.0", day="2026-11-11", installer="com.aurora.store", *, stdout=None, code=0, stderr=""):
    text = DUMPSYS.format(version=version, day=day, installer=installer) if stdout is None else stdout
    return lambda args: subprocess.CompletedProcess(args, code, text, stderr)


def play(monkeypatch, *, version="2.392.0", updated="Dec 15, 2026"):
    page = f"<div>Updated on</div><div class=\"x\">{updated}</div>"
    if version:
        page += f'<script>[[["{version}"]],[[[36]]]]</script>'
    seen = []
    monkeypatch.setattr(check.store, "http_request", lambda url, method="GET": (seen.append(url), (200, {}, page.encode()))[1])
    return seen


def run(capsys, *argv, runner=None):
    code = check.main(list(argv), runner or device())
    return code, capsys.readouterr().out


@pytest.mark.parametrize("have,expected,code", [
    ("2.385.0", "OUTDATED", 3),
    ("2.392", "CURRENT", 0),
    ("2.392.0-release", "CURRENT", 0),
    ("2.400.0", "CURRENT", 0),
    ("2.39.0", "OUTDATED", 3),
])
def test_versions_compare_by_number(monkeypatch, capsys, have, expected, code):
    play(monkeypatch)
    got, out = run(capsys, "com.example.app", "--serial", "s", runner=device(have))
    assert (got, out.splitlines()[-1].split(":")[0]) == (code, expected)
    assert "versionCode 29794486" in out


@pytest.mark.parametrize("day,installer,expected", [
    ("2026-11-11", "com.aurora.store", 3),
    ("2026-12-20", "com.aurora.store", 0),
    ("2026-12-20", "null", 4),
    ("2026-12-15", "com.aurora.store", 4),
])
def test_page_without_a_version_falls_back_to_dates_and_says_so(monkeypatch, capsys, day, installer, expected):
    play(monkeypatch, version=None)
    code, out = run(capsys, "com.example.app", "--serial", "s", runner=device(day=day, installer=installer))
    assert code == expected
    assert "shows no version" in out


def test_version_on_disk_against_a_page_without_one_is_unknown(monkeypatch, capsys):
    play(monkeypatch, version=None)
    assert run(capsys, "com.example.app", "--have", "1.0")[0] == 4


def test_failures_are_unknown_and_say_what_failed(monkeypatch, capsys):
    play(monkeypatch)
    code, out = run(capsys, "com.example.app", "--serial", "s", runner=device(stdout="Unable to find package"))
    assert code == 4 and "not installed" in out
    code, out = run(capsys, "com.example.app", "--serial", "s", runner=device(stdout="", code=1, stderr="device offline"))
    assert code == 4 and "device offline" in out

    def missing(url, method="GET"):
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(check.store, "http_request", missing)
    code, out = run(capsys, "com.example.app", "--have", "1.0")
    assert code == 4 and "--country" in out
    monkeypatch.setattr(check.store, "http_request", lambda url, method="GET": (200, {}, b"<html>consent</html>"))
    code, out = run(capsys, "com.example.app", "--have", "1.0")
    assert code == 4 and "Updated on" in out


def test_ios_lookup_and_country(monkeypatch, capsys):
    body = b'{"results":[{"version":"9.3.0","currentVersionReleaseDate":"2026-12-14T08:55:05Z"}]}'
    seen = []
    monkeypatch.setattr(check.store, "http_request", lambda url, method="GET": (seen.append(url), (200, {}, body))[1])
    assert run(capsys, "336353151", "--have", "9.2", "--country", "nl")[0] == 3
    assert run(capsys, "com.example.ios", "--ios", "--have", "9.3.0")[0] == 0
    assert "id=336353151" in seen[0] and "country=nl" in seen[0]
    assert "bundleId=com.example.ios" in seen[1]


@pytest.mark.parametrize("argv", [["com.x; reboot", "--serial", "s"], ["123456", "--serial", "s"], ["com.example.app"]])
def test_bad_arguments_are_rejected(argv):
    with pytest.raises(SystemExit) as error:
        check.main(argv, device())
    assert error.value.code == 2


def test_mobile_routes_point_at_the_version_check():
    for path in ("skills/android-adb/SKILL.md", "skills/android-adb/references/apk-acquisition.md",
                 "skills/bunny/references/dispatch.md"):
        assert "`apk-testing`" in (ROOT / path).read_text(encoding="utf-8"), path
