"""The Android UI dump helper must never emit an input field's value."""
from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "android-adb" / "scripts" / "ui_dump_sanitized.py"

XML = b"""<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="com.example" bounds="[0,0][1080,2400]" clickable="false" password="false">
    <node index="0" text="masked-secret-value" hint="Password" content-desc="secret-desc" class="android.widget.EditText"
          resource-id="com.example:id/password" package="com.example" bounds="[0,100][1080,200]"
          clickable="true" focusable="true" focused="true" password="false" />
    <node index="1" text="typed-secret-2" class="com.google.android.material.textfield.TextInputEditText" package="com.example" bounds="[0,200][1080,300]" clickable="true" password="false" />
    <node index="2" text="otp-secret-3" class="android.widget.TextView" package="com.example" bounds="[0,300][1080,400]" clickable="false" password="true" />
    <node index="3" text="displayed-email@example.test" class="android.widget.TextView" package="com.example" bounds="[0,400][1080,500]" clickable="false" password="false" />
    <node index="4" text="Sign in" class="android.widget.Button" resource-id="com.example:id/login" package="com.example" bounds="[0,500][1080,600]" clickable="true" password="false" />
    <node index="5" text="" content-desc="owner-email@example.test" class="com.example.ui.AccountChipView" resource-id="com.example:id/chip" package="com.example" bounds="[0,600][1080,700]" clickable="true" password="false" />
    <node index="6" text="4821" class="com.example.ui.PinView" resource-id="com.example:id/pin" package="com.example" bounds="[0,700][1080,800]" clickable="true" password="false" />
    <node index="7" text="" content-desc="Navigate up" class="android.widget.ImageButton" package="com.example" bounds="[0,800][100,900]" clickable="true" password="false" />
    <node index="8" text="radio-label-secret" class="android.widget.RadioButton" resource-id="com.example:id/radio" package="com.example" bounds="[0,900][1080,1000]" clickable="true" password="false" />
    <node index="9" text="switch-label-secret" class="androidx.appcompat.widget.SwitchCompat" resource-id="com.example:id/switch" package="com.example" bounds="[0,1000][1080,1100]" clickable="true" password="false" />
  </node>
</hierarchy>"""
SECRETS = (b"masked-secret-value", b"secret-desc", b"typed-secret-2", b"otp-secret-3", b"displayed-email",
           b"owner-email", b"4821", b"radio-label-secret", b"switch-label-secret")


def _module():
    spec = importlib.util.spec_from_file_location("ui_dump_sanitized", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_runner(xml: bytes, calls: list[list[str]], *, dump_rc: int = 0):
    def runner(args):
        calls.append(list(args))
        if "uiautomator" in args:
            return subprocess.CompletedProcess(args, dump_rc, b"UI hierchary dumped to: x", b"")
        if "cat" in args:
            return subprocess.CompletedProcess(args, 0, xml, b"")
        return subprocess.CompletedProcess(args, 0, b"", b"")
    return runner


def test_input_values_never_appear_even_with_labels(capsys):
    module = _module()
    calls: list[list[str]] = []
    for labels in ([], ["--labels"]):
        assert module.main(["--serial", "127.0.0.1:5555", *labels], runner=_fake_runner(XML, calls)) == 0
        out = capsys.readouterr().out
        for secret in SECRETS:
            assert secret.decode() not in out, secret
        nodes = json.loads(out)["nodes"]
        password_field = next(n for n in nodes if n["resource_id"] == "com.example:id/password")
        assert password_field["input"] is True and password_field["has_text"] is True
        assert "label" not in password_field
    nodes = json.loads(out)["nodes"]
    button = next(n for n in nodes if n["resource_id"] == "com.example:id/login")
    assert button["label"] == "Sign in"
    assert next(n for n in nodes if n["class"] == "android.widget.ImageButton")["label"] == "Navigate up"
    for custom in ("com.example:id/chip", "com.example:id/pin", "com.example:id/radio", "com.example:id/switch"):
        assert "label" not in next(n for n in nodes if n["resource_id"] == custom)


def test_device_file_is_removed_even_when_parsing_fails(capsys):
    module = _module()
    calls: list[list[str]] = []
    assert module.main(["--serial", "127.0.0.1:5555"], runner=_fake_runner(b"ERROR: not xml masked-secret", calls)) == 2
    captured = capsys.readouterr()
    assert "masked-secret" not in captured.out + captured.err
    dumped = next(c for c in calls if "uiautomator" in c)[-1]
    assert calls[-1][-3:] == ["rm", "-f", dumped]
    assert dumped.startswith("/data/local/tmp/bbh-ui-")


def test_failed_dump_still_cleans_up_and_reports_only_the_exit_code(capsys):
    module = _module()
    calls: list[list[str]] = []
    assert module.main(["--serial", "127.0.0.1:5555"], runner=_fake_runner(XML, calls, dump_rc=1)) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "uiautomator dump failed (exit 1)"}
    assert calls[-1][3:5] == ["shell", "rm"]
