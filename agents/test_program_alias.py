"""Offline: a scopes/<alias> symlink resolves to one canonical program tree."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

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


def _split(tmp_path: Path, *trees: str) -> tuple[Path, Path]:
    shared, _ = _layout(tmp_path)
    for name in trees:
        (shared / "web_bounty" / name / "web").mkdir(parents=True)
    return shared, shared / "web_bounty"


@pytest.mark.parametrize("asked, other", [("acme", "acme_industries"), ("acme_industries", "acme")])
def test_a_store_reads_the_name_it_was_given_and_names_the_other_tree(tmp_path, capsys, asked, other):
    """Following the alias would hide the tree it stops reading, so the store stays put and says so."""
    shared, base = _split(tmp_path, "acme", "acme_industries")
    layout = storage_resolver.resolve_storage(asked, lane="web", root_override=shared)
    assert layout.program_root == base / asked
    err = capsys.readouterr().err
    assert str(base / other) in err and f"run it again as {other!r}" in err
    storage_resolver.resolve_storage(asked, lane="api", root_override=shared)
    assert capsys.readouterr().err == ""  # said once per command


def test_one_tree_or_a_merged_link_is_not_a_split(tmp_path, capsys):
    shared, base = _split(tmp_path, "acme_industries")
    storage_resolver.resolve_storage("acme_industries", lane="web", root_override=shared)
    (base / "acme").symlink_to("acme_industries")
    storage_resolver.resolve_storage("acme_industries", lane="web", root_override=shared)
    assert capsys.readouterr().err == ""


def test_every_store_reader_names_the_second_tree(tmp_path):
    shared, _ = _split(tmp_path, "acme", "acme_industries")
    readers = {
        "agents/me_ledger.py": ["list", "--program", "acme", "--family", "web_bounty", "--lane", "web", "--root", str(shared)],
        "agents/blockers.py": ["list", "--program", "acme", "--root", str(shared)],
        "agents/error_store.py": ["--root", str(shared), "query", "--program", "acme"],
        "agents/map_store.py": ["query", "--program", "acme", "--lane", "web", "--root", str(shared)],
        "agents/leads.py": ["search", "--program", "acme", "--lane", "web", "--root", str(shared)],
    }
    root = Path(storage_resolver.__file__).resolve().parents[1]
    for script, args in readers.items():
        proc = subprocess.run([sys.executable, script, *args], cwd=root, capture_output=True, text=True, check=False)
        assert "holds a separate tree" in proc.stderr, (script, proc.returncode, proc.stderr[-600:])


def test_a_new_program_is_created_under_its_own_name(tmp_path, monkeypatch, capsys):
    from scripts import program_init

    shared, _ = _layout(tmp_path)
    args = {"lanes": ["web"], "shared_root": shared, "artifact_root": tmp_path / "artifacts",
            "platform": None, "skip_scope": True, "dry_run": False}
    assert program_init.initialize_program("acme", **args)["program"] == "acme_industries"
    assert not (shared / "web_bounty" / "acme").exists()
    (shared / "web_bounty" / "acme").mkdir()
    assert program_init.initialize_program("acme", **args)["program"] == "acme"  # its data is already there
