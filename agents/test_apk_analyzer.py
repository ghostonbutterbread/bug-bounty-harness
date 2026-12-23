"""APK analyzer: rules that match real smali, and scans that say what they did not cover."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from agents import apk_analyzer

SMALI = """.class public Lcom/ex/Main;
.super Landroid/app/Activity;

.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    return-object v0
.end method

.method public risky()V
    const/4 v2, 0x1
    const-string v1, "prefs"
    invoke-virtual {p0, v1, v2}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;
    invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    invoke-virtual {v0, v1}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    invoke-static {p0, v3, v4, v5}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
    invoke-virtual {v0, v1, v2}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;
    invoke-virtual {v0, v1, v2}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V
    invoke-virtual {v0, v1, v2}, Lcom/fasterxml/jackson/databind/ObjectMapper;->readValue(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;
    invoke-virtual {p0, v1}, Lcom/ex/Main;->startActivity(Landroid/content/Intent;)V
    invoke-virtual {p0, v1}, Lcom/ex/Main;->startActivity(Landroid/content/Intent;)V
.end method

.method public safe()V
    const/4 v2, 0x1
    const/4 v2, 0x0
    invoke-virtual {p0, v1, v2}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;
.end method
"""


@pytest.fixture
def scan(tmp_path, monkeypatch, capsys):
    """Write a decoded app, run the command line, return (exit code, report JSON, stdout, stderr)."""
    app = tmp_path / "app"
    app.mkdir()

    def run(*flags: str, manifest: str | None = "", smali: str | None = SMALI, files: dict[str, str] | None = None,
            target: Path = app):
        written = dict(files or {})
        if manifest is not None:
            written["AndroidManifest.xml"] = (
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.ex">'
                f'{manifest or "<application/>"}</manifest>')
        if smali is not None:
            written["smali/com/ex/Main.smali"] = smali
        for name, text in written.items():
            (app / name).parent.mkdir(parents=True, exist_ok=True)
            (app / name).write_text(text, encoding="utf-8")
        monkeypatch.setattr(apk_analyzer, "FINDINGS", [])
        monkeypatch.setattr(apk_analyzer, "SubagentLogger", None)
        code = apk_analyzer.main(["demo", str(target), "--output-dir", str(tmp_path / "out"), *flags])
        output = capsys.readouterr()
        reports = sorted((tmp_path / "out").glob("*.json"))
        return code, json.loads(reports[-1].read_text(encoding="utf-8")) if reports else None, output.out, output.err

    run.app = app
    run.root = tmp_path
    return run


def test_the_rules_match_smali(scan):
    code, report, _, _ = scan()
    lines = {(item["surface"], item["line"]) for item in report["findings"]}
    assert code == 0
    assert lines == {
        ("file-provider", 4), ("file-permission", 9), ("command-injection", 12), ("code-execution", 13),
        ("pendingintent-hijacking", 14), ("sql-injection", 15), ("webview-rce", 16), ("deserialization", 17),
        ("intent-hijacking", 18), ("intent-hijacking", 19),
    }


def test_a_view_intent_pairs_with_set_data_in_the_same_method_only(scan):
    view = 'const-string v1, "android.intent.action.VIEW"\n'
    set_data = "invoke-virtual {v0, v1}, Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;\n"
    far = view + "nop\n" * 3000 + set_data + ".end method\n"
    _, report, _, _ = scan(smali=far + view + ".end method\n" + set_data)
    assert [(item["surface"], item["line"]) for item in report["findings"]] == [("intent-redirect", 1)]


def test_no_rule_has_an_unbounded_gap():
    assert [entry[0] for entry in apk_analyzer.SMALI_PATTERNS if ".*" in entry[0]] == []


@pytest.mark.parametrize("target", ["missing", "app.apk", "empty"])
def test_nothing_to_scan_is_an_error_not_zero_findings(scan, target):
    (scan.root / "app.apk").write_bytes(b"PK")
    (scan.root / "empty").mkdir()
    code, report, out, error = scan(target=scan.root / target)
    assert code == 1 and report is None
    assert "nothing was scanned" in error and "0 findings" not in out


def test_a_binary_manifest_and_missing_code_are_named(scan):
    (scan.app / "AndroidManifest.xml").write_bytes(b"\x03\x00\x08\x00")
    code, report, out, error = scan(manifest=None, smali=None)
    assert code == 3 and "Scan INCOMPLETE" in out
    assert "not readable XML" in error and "no smali files" in error
    assert len(report["not_scanned"]) == 2
    assert "these were not scanned" in next((scan.root / "out").glob("*.md")).read_text(encoding="utf-8")


def test_skipped_and_unreadable_code_files_are_named(scan, monkeypatch):
    read_text = Path.read_text

    def guarded(self, *args, **kwargs):
        if self.name == "Locked.smali":
            raise PermissionError("denied")
        return read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded)
    code, report, _, error = scan("--max-file-bytes", "4000", files={
        "smali/Big.smali": "x" * 5000, "smali/Locked.smali": "x"})
    assert code == 3
    assert "smali/Big.smali" in error and "smali/Locked.smali" in error
    assert len(report["not_scanned"]) == 2


def test_cleartext_is_read_from_where_android_keeps_it(scan):
    code, report, _, _ = scan(
        manifest='<application android:networkSecurityConfig="@xml/net" android:usesCleartextTraffic="true"/>',
        files={"res/xml/net.xml": '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'},
        smali=".class LA;")
    assert code == 0
    assert [item["file"] for item in report["findings"]] == ["AndroidManifest.xml", "res/xml/net.xml"]


def test_exported_components_are_found_in_any_attribute_order(scan):
    receivers = "".join(f'<receiver android:name="com.ex.R{index}" android:exported="true"/>' for index in range(7))
    _, report, _, _ = scan(smali=".class LA;", manifest=(
        f'<application><activity android:name="com.ex.LoginActivity" android:exported="true"/>{receivers}'
        '<activity android:name="com.ex.AdminActivity" android:exported="true" android:permission="com.ex.SIGNATURE"/>'
        "</application>"))
    evidence = [item["evidence"] for item in report["findings"]]
    assert evidence == ["com.ex.LoginActivity", ", ".join(f"com.ex.R{index}" for index in range(7))]


def test_every_distinct_secret_in_an_asset_is_reported(scan):
    keys = [letter * 24 for letter in "AB"]
    (scan.app / "assets").mkdir()
    (scan.app / "assets/logo.png").write_bytes(b"\x89PNG\x00")
    code, report, out, _ = scan(smali=".class LA;", files={
        "assets/config.js": f'api_key = "{keys[0]}";\neval(a); eval(b);\napi_key = "{keys[1]}";\n'})
    secrets = [item for item in report["findings"] if item["surface"] == "secrets"]
    assert code == 0
    assert [(item["line"], key in item["evidence"]) for item, key in zip(secrets, keys)] == [(1, True), (3, True)]
    assert [item["description"] for item in report["findings"] if item["surface"] == "code-injection"] == [
        "eval() call in JavaScript asset in assets/config.js (2 times)"]
    assert "1 text file(s) searched, 1 binary file(s) not searched" in out


def test_a_second_scan_keeps_the_first_report(scan, monkeypatch):
    scan()
    first = {path.name for path in (scan.root / "out").iterdir()}
    real = apk_analyzer.datetime

    class Later(real):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) + timedelta(seconds=2)

    monkeypatch.setattr(apk_analyzer, "datetime", Later)
    scan()
    assert first < {path.name for path in (scan.root / "out").iterdir()}
