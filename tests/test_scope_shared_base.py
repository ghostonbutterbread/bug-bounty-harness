"""HARNESS_SHARED_BASE moves scope for the tools that write it and the tools that read it."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents import scope_puller, scope_seed_files, storage_resolver  # noqa: E402

SCOPE = {
    "program": "demo", "platform": "hackerone", "source_url": "https://hackerone.com/demo/policy_scopes",
    "domains": {"*.example.test"}, "urls": set(), "out_of_scope": [{"name": "no.example.test", "category": "url"}],
}


@pytest.mark.parametrize("configured", ("shared/web_bounty", "shared/binaries", "custom"))
def test_both_resolvers_agree(tmp_path, monkeypatch, configured):
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / configured))
    assert scope_seed_files.scopes_base() == storage_resolver.default_scopes_base()


def test_without_the_variable_scope_stays_under_home(tmp_path, monkeypatch):
    monkeypatch.delenv("HARNESS_SHARED_BASE", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert scope_puller.scopes_root() == tmp_path / "Shared/scopes"
    assert scope_seed_files.legacy_recon_base() == tmp_path / "Shared/bounty_recon"


def test_a_redirected_save_leaves_home_alone_and_the_checker_reads_it(tmp_path, monkeypatch):
    home, shared = tmp_path / "home", tmp_path / "scratch"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared / "web_bounty"))
    scope_puller.save_scope("demo", dict(SCOPE))
    assert not (home / "Shared").exists()
    assert (shared / "scopes/demo/in-scope.txt").exists()
    assert (shared / "bounty_recon/demo/scope/in-scope.txt").exists()

    env = {**os.environ, "HOME": str(home), "HARNESS_SHARED_BASE": str(shared / "web_bounty")}
    run = subprocess.run(
        [sys.executable, str(ROOT / "agents/scope_validator.py"), "check", "--program", "demo", "--json",
         "app.example.test", "no.example.test"], env=env, capture_output=True, text=True, timeout=60)
    states = [row["state"] for row in json.loads(run.stdout)["results"]]
    assert states == ["in", "out"], run.stdout + run.stderr
