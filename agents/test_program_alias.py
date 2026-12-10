"""Offline: a scopes/<alias> symlink resolves to one canonical program tree."""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

from agents import storage_resolver
import agents.recon.tool_run as tool_run


def _layout(tmp_path: Path) -> tuple[Path, Path]:
    shared = tmp_path / "Shared"
    scopes = shared / "scopes"
    (scopes / "acme_industries").mkdir(parents=True)
    (scopes / "acme").symlink_to("acme_industries")
    return shared, scopes


def test_alias_symlink_resolves_and_warns(tmp_path, capsys):
    shared, scopes = _layout(tmp_path)
    (shared / "web_bounty" / "acme").mkdir(parents=True)
    got = storage_resolver.canonical_program("acme", scopes_base=scopes, family_root=shared / "web_bounty")
    assert got == "acme_industries"
    err = capsys.readouterr().err
    assert "alias 'acme' resolves to 'acme_industries'" in err
    assert "separate tree still exists" in err


def test_non_alias_and_foreign_symlink_are_unchanged(tmp_path, capsys):
    shared, scopes = _layout(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (scopes / "foreign").symlink_to(outside)
    for name in ("acme_industries", "unknown", "foreign", "../x", ""):
        assert storage_resolver.canonical_program(name, scopes_base=scopes) == name
    assert capsys.readouterr().err == ""


def test_resolve_uses_canonical_program(tmp_path, monkeypatch):
    shared, _ = _layout(tmp_path)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared / "web_bounty"))
    layout = storage_resolver.resolve("acme", lane="web")
    assert layout.program == "acme_industries"


def test_tool_run_writes_under_canonical_program(tmp_path):
    shared, _ = _layout(tmp_path)
    base = shared / "web_bounty"
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc = tool_run.main(["acme", "--shared-base", str(base), "--tool", "t", "--run-id", "r", "--no-promote",
                            "--", sys.executable, "-c", "print('row')"])
    assert rc == 0
    assert list((base / "acme_industries" / "web" / "recon" / "tools" / "t" / "runs").glob("*/r"))
    assert not (base / "acme").exists()


def test_recon_docs_resolves_aliases_against_the_overridden_root(tmp_path, monkeypatch):
    from agents import recon_docs

    live = tmp_path / "live" / "Shared"
    (live / "scopes" / "acme_live").mkdir(parents=True)
    (live / "scopes" / "acme").symlink_to("acme_live")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(live / "web_bounty"))
    override, _ = _layout(tmp_path / "override")
    source = tmp_path / "docs.jsonl"
    source.write_text(json.dumps({"url": "https://docs.example.test/api"}) + "\n")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert recon_docs.main(["acme", "--target", "example.test", "--input", str(source),
                                "--root", str(override), "--run-id", "docs"]) == 0
    assert (override / "web_bounty" / "acme_industries").is_dir()
    assert not (override / "web_bounty" / "acme_live").exists()
    assert not (override / "web_bounty" / "acme").exists()
