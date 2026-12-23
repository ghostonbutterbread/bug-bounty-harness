"""APK mapping: one decode per APK, honest gaps, and facts taken from the real manifest."""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

import pytest

from agents import apk_prefingerprint as prefingerprint
from agents.apk_surface_registry import ApkSurfaceRegistry

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
  <application>{body}</application>
</manifest>
"""


def decoded_app(root: Path, body: str = "", package: str = "com.ex", smali: dict[str, str] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "AndroidManifest.xml").write_text(MANIFEST.format(package=package, body=body), encoding="utf-8")
    for name, text in (smali if smali is not None else {"com/ex/Main": ".class Lcom/ex/Main;\n"}).items():
        path = root / "smali" / f"{name}.smali"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def fake_apktool(tmp_path, monkeypatch):
    """An `apktool d -f -o OUT APK` that names the package after the APK's bytes."""
    tool = tmp_path / "bin" / "apktool"
    tool.parent.mkdir()
    tool.write_text(
        "#!/bin/sh\n"
        '[ -n "$APKTOOL_FAIL" ] && { mkdir -p "$4"; echo "<manifest/>" > "$4/AndroidManifest.xml"; echo "brut: broken" >&2; exit 1; }\n'
        'mkdir -p "$4/smali/com/ex"; echo ".class Lcom/ex/Main;" > "$4/smali/com/ex/Main.smali"\n'
        'printf \'<manifest package="%s"><application/></manifest>\' "$(cat "$5")" > "$4/AndroidManifest.xml"\n',
        encoding="utf-8",
    )
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool.parent}{os.pathsep}{os.environ['PATH']}")
    return tool


def test_a_second_apk_is_not_mapped_from_the_first_ones_code(tmp_path, fake_apktool):
    for version in ("v1", "v2"):
        (tmp_path / f"{version}.apk").write_text(version, encoding="utf-8")
    first = prefingerprint.build_surface_registry("demo", tmp_path / "v1.apk", output_root=tmp_path / "out")
    second = prefingerprint.build_surface_registry("demo", tmp_path / "v2.apk", output_root=tmp_path / "out")
    assert (first["package_name"], second["package_name"]) == ("v1", "v2")
    assert Path(first["extracted_root"]).is_dir(), "the older decode stays usable"


def test_an_older_unlabelled_decode_is_named_but_never_reused(tmp_path, monkeypatch, capsys):
    legacy = decoded_app(tmp_path / "out" / "extracted", package="old.version")
    (legacy / "apktool.yml").write_text("apkFileName: app-1.apk\n", encoding="utf-8")
    (tmp_path / "app-2.apk").write_text("new", encoding="utf-8")
    monkeypatch.setattr(prefingerprint.shutil, "which", lambda name: None)
    code = prefingerprint.main(["demo", str(tmp_path / "app-2.apk"), "--output-root", str(tmp_path / "out")])
    error = capsys.readouterr().err
    assert code == prefingerprint.EXIT_FAILED
    assert "nothing was mapped" in error and "apktool" in error and "app-1.apk" in error
    assert not (tmp_path / "out" / "surface_registry.json").exists()


def test_a_failed_decode_is_an_error_and_is_not_reused(tmp_path, fake_apktool, monkeypatch, capsys):
    (tmp_path / "app.apk").write_text("app", encoding="utf-8")
    argv = ["demo", str(tmp_path / "app.apk"), "--output-root", str(tmp_path / "out")]
    monkeypatch.setenv("APKTOOL_FAIL", "1")
    assert prefingerprint.main(argv) == prefingerprint.EXIT_FAILED
    assert "brut: broken" in capsys.readouterr().err
    monkeypatch.delenv("APKTOOL_FAIL")
    assert prefingerprint.main(argv) == 0


@pytest.mark.parametrize("target", ["missing.apk", "empty"])
def test_no_apk_is_an_error(tmp_path, target, capsys):
    (tmp_path / "empty").mkdir()
    code = prefingerprint.main(["demo", str(tmp_path / target), "--output-root", str(tmp_path / "out")])
    assert code == prefingerprint.EXIT_FAILED and "nothing was mapped" in capsys.readouterr().err


def test_a_binary_manifest_says_what_to_pass_instead(tmp_path, capsys):
    root = decoded_app(tmp_path / "unzipped")
    (root / "AndroidManifest.xml").write_bytes(b"\x03\x00\x08\x00")
    code = prefingerprint.main(["demo", str(root), "--output-root", str(tmp_path / "out")])
    assert code == prefingerprint.EXIT_FAILED and "decoded with apktool" in capsys.readouterr().err


def test_a_folder_without_code_is_incomplete(tmp_path, capsys):
    root = decoded_app(tmp_path / "app", smali={})
    code = prefingerprint.main(["demo", str(root), "--output-root", str(tmp_path / "out")])
    assert code == prefingerprint.EXIT_PARTIAL
    assert "no code was scanned" in capsys.readouterr().err
    registry = ApkSurfaceRegistry.load(tmp_path / "out" / "surface_registry.json")
    assert registry.payload["incomplete"]


def test_split_apks_add_their_native_libraries_and_name_unread_code(tmp_path, fake_apktool):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "base.apk").write_text("base", encoding="utf-8")
    with zipfile.ZipFile(bundle / "split_config.arm64_v8a.apk", "w") as archive:
        archive.writestr("lib/arm64-v8a/libcrypto.so", "elf")
    with zipfile.ZipFile(bundle / "split_features.apk", "w") as archive:
        archive.writestr("classes.dex", "dex")
    result = prefingerprint.build_surface_registry("demo", bundle, output_root=tmp_path / "out")
    assert result["stats"]["native_lib_count"] == 1
    registry = ApkSurfaceRegistry.load(result["surface_registry_path"])
    assert registry.payload["native_libs"][0]["file_path"].endswith("split_config.arm64_v8a.apk!lib/arm64-v8a/libcrypto.so")
    assert result["incomplete"] == ["split APK has code that was not scanned: split_features.apk"]


def test_version_and_sdk_come_from_apktool_yml(tmp_path):
    root = decoded_app(tmp_path / "app")
    (root / "apktool.yml").write_text(
        "version: 2.10.0\nsdkInfo:\n  minSdkVersion: 32\n  targetSdkVersion: '36'\n"
        "versionInfo:\n  versionCode: 349041\n  versionName: 2026.04.01-beta\n", encoding="utf-8")
    payload = ApkSurfaceRegistry.load(
        prefingerprint.build_surface_registry("demo", root, output_root=tmp_path / "out")["surface_registry_path"]
    ).payload
    assert (payload["version_name"], payload["version_code"]) == ("2026.04.01-beta", "349041")
    assert (payload["min_sdk"], payload["target_sdk"]) == ("32", "36")


def test_aliases_inner_classes_and_split_data_tags_are_resolved(tmp_path):
    root = decoded_app(
        tmp_path / "app",
        '<activity-alias android:exported="true" android:name=".Icon" android:targetActivity=".Main"/>'
        '<receiver android:exported="true" android:name=".Outer$Hook"/>'
        '<activity android:exported="false" android:name=".Main"><intent-filter>'
        '<data android:scheme="exapp"/><data android:host="open"/></intent-filter></activity>',
        smali={"com/ex/Main": ".class Lcom/ex/Main;\n", "com/ex/Outer$Hook": ".class Lcom/ex/Outer$Hook;\n"},
    )
    result = prefingerprint.build_surface_registry("demo", root, output_root=tmp_path / "out")
    registry = ApkSurfaceRegistry.load(result["surface_registry_path"])
    files = {item["class_name"]: item["file_path"] for item in registry.payload["components"]}
    assert files == {"com.ex.Icon": "smali/com/ex/Main.smali", "com.ex.Outer$Hook": "smali/com/ex/Outer$Hook.smali"}
    scheme = registry.payload["url_schemes"][0]
    assert scheme["evidence"] == ["host=open path=*"] and scheme["exported"] is False
    assert registry.expand_class("com.ex.Outer$Hook", requested_by="test", reason="test")[0] == "smali/com/ex/Outer$Hook.smali"


def test_the_python_scan_counts_every_match_and_names_unreadable_files(tmp_path, monkeypatch):
    call = "invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
    root = decoded_app(tmp_path / "app", smali={"com/ex/Main": call * 9, "com/ex/Locked": "x"})
    monkeypatch.setattr(prefingerprint.shutil, "which", lambda name: None)
    read_text = Path.read_text

    def guarded(self, *args, **kwargs):
        if self.name == "Locked.smali":
            raise PermissionError("denied")
        return read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded)
    result = prefingerprint.build_surface_registry("demo", root, output_root=tmp_path / "out")
    payload = json.loads(read_text(Path(result["surface_registry_path"]), encoding="utf-8"))
    assert payload["smali_hints"][0]["metadata"]["match_count"] == 9
    assert result["incomplete"] == ["1 smali file(s) could not be read"]
